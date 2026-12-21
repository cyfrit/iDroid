// SPDX-License-Identifier: GPL-3.0-or-later
// Zero-copy GPU-to-GPU HEVC/H.265 video streamer for Linux headless gpu-host:
//   Vulkan VkImage (DMA-BUF in VRAM) -> VA-API VPP (BGRA->NV12 in VRAM)
//   -> VA-API VCN4 HEVC hardware encoder -> in-memory fMP4 (per-frame flush)
//   -> Unix domain socket -> WebUI MSE <video> over Tailscale.
// Zero CPU pixel copies, zero PCIe readback.
#pragma once

#if defined(__linux__) && !defined(__ANDROID__) && defined(IDROID_HEVC_STREAM)

#include <drm/drm_fourcc.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <reims_vgpu.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <va/va.h>
#include <va/va_drm.h>
#include <va/va_drmcommon.h>
#include <va/va_vpp.h>

extern "C" {
#include <libavcodec/avcodec.h>
#include <libavformat/avformat.h>
#include <libavutil/avutil.h>
#include <libavutil/hwcontext.h>
#include <libavutil/hwcontext_vaapi.h>
#include <libavutil/opt.h>
#include <libavutil/pixfmt.h>
}

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

class HevcStream {
 public:
  // Wire protocol on Unix socket (little-endian):
  //   struct MsgHdr { uint32_t kind; uint32_t size; };
  //   kind 1: fMP4 init segment (ftyp + moov with hvc1/hvcC)
  //   kind 2: fMP4 media fragment (moof + mdat, non-keyframe)
  //   kind 3: fMP4 media fragment (moof + mdat, IDR keyframe)
  //   kind 4: JSON telemetry line (fps, bitrate, encode_ms, resolution, in_place)
  static constexpr uint32_t kKindInit = 1;
  static constexpr uint32_t kKindFrag = 2;
  static constexpr uint32_t kKindKeyFrag = 3;
  static constexpr uint32_t kKindStats = 4;

  explicit HevcStream(void (*say)(const char* fmt, ...)) : say_(say) {}

  ~HevcStream() { stop(); }

  bool start(const std::string& sock_path, uint32_t qp = 22) {
    sock_path_ = sock_path;
    qp_ = qp;
    const char* drm_path = getenv("IDROID_DRM_DEVICE");
    if (!drm_path || !*drm_path) drm_path = "/dev/dri/renderD129";

    drm_fd_ = open(drm_path, O_RDWR | O_CLOEXEC);
    if (drm_fd_ < 0) {
      say_("hevc-stream: cannot open %s: %s", drm_path, strerror(errno));
      return false;
    }
    va_dpy_ = vaGetDisplayDRM(drm_fd_);
    if (!va_dpy_) {
      say_("hevc-stream: vaGetDisplayDRM(%s) failed", drm_path);
      return false;
    }
    int major = 0, minor = 0;
    VAStatus vas = vaInitialize(va_dpy_, &major, &minor);
    if (vas != VA_STATUS_SUCCESS) {
      say_("hevc-stream: vaInitialize failed (%d)", vas);
      va_dpy_ = nullptr;
      return false;
    }

    // Create VA-API VPP config + context for pure in-VRAM BGRA->NV12 conversion.
    vas = vaCreateConfig(va_dpy_, VAProfileNone, VAEntrypointVideoProc, nullptr, 0, &vpp_cfg_);
    if (vas != VA_STATUS_SUCCESS) {
      say_("hevc-stream: vaCreateConfig(VPP) failed (%d)", vas);
      return false;
    }
    vas = vaCreateContext(va_dpy_, vpp_cfg_, 0, 0, 0, nullptr, 0, &vpp_ctx_);
    if (vas != VA_STATUS_SUCCESS) {
      say_("hevc-stream: vaCreateContext(VPP) failed (%d)", vas);
      return false;
    }

    // Wrap our VADisplay inside FFmpeg AVHWDeviceContext (zero extra DRM open).
    hw_device_ctx_ = av_hwdevice_ctx_alloc(AV_HWDEVICE_TYPE_VAAPI);
    if (!hw_device_ctx_) {
      say_("hevc-stream: av_hwdevice_ctx_alloc failed");
      return false;
    }
    auto* dev_ctx = reinterpret_cast<AVHWDeviceContext*>(hw_device_ctx_->data);
    auto* va_ctx = reinterpret_cast<AVVAAPIDeviceContext*>(dev_ctx->hwctx);
    va_ctx->display = va_dpy_;
    if (av_hwdevice_ctx_init(hw_device_ctx_) < 0) {
      say_("hevc-stream: av_hwdevice_ctx_init failed");
      return false;
    }

    // Listen on Unix stream socket for WebUI broadcaster(s).
    unlink(sock_path_.c_str());
    listen_fd_ = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd_ < 0) {
      say_("hevc-stream: socket() failed: %s", strerror(errno));
      return false;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (sock_path_.size() >= sizeof addr.sun_path) {
      say_("hevc-stream: socket path too long: %s", sock_path_.c_str());
      return false;
    }
    memcpy(addr.sun_path, sock_path_.c_str(), sock_path_.size() + 1);
    if (bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 ||
        listen(listen_fd_, 16) != 0) {
      say_("hevc-stream: bind/listen %s failed: %s", sock_path_.c_str(), strerror(errno));
      close(listen_fd_);
      listen_fd_ = -1;
      return false;
    }

    running_.store(true);
    accept_thread_ = std::thread([this] { accept_loop(); });
    say_("hevc-stream: ready on %s via %s (VA-API %d.%d, zero-copy DMA-BUF -> VPP -> HEVC, qp=%u)",
         sock_path_.c_str(), drm_path, major, minor, qp_);
    return true;
  }

  void set_on_client_join(std::function<void()> cb) {
    std::lock_guard<std::mutex> g(cb_mu_);
    on_client_join_ = std::move(cb);
  }

  void request_idr() { force_idr_.store(true, std::memory_order_release); }

  uint64_t known_generation() const { return imported_gen_; }

  bool has_clients() {
    std::lock_guard<std::mutex> g(clients_mu_);
    return !clients_.empty();
  }

  // Encodes the Vulkan-rendered VRAM DMA-BUF frame directly via VA-API VPP + HEVC.
  // Called from the dedicated encoder thread in gpu-host.
  bool encode_dmabuf(const RvgDisplayDmaBuf& db, double draw_ms) {
    if (!running_.load(std::memory_order_relaxed)) return false;
    if (!db.has_frame || db.width == 0 || db.height == 0) {
      if (db.fd >= 0) close(db.fd);
      return false;
    }

    const auto t0 = std::chrono::steady_clock::now();

    // 1. Import DMA-BUF fd ONCE per Vulkan surface generation.
    if (db.fd >= 0 || db.generation != imported_gen_ || src_va_surface_ == VA_INVALID_SURFACE) {
      if (db.fd < 0) {
        say_("hevc-stream: missing dmabuf fd for generation %llu", (unsigned long long)db.generation);
        return false;
      }
      if (!import_dmabuf(db)) return false;
    }

    // 2. Initialize / re-initialize HEVC encoder + fMP4 muxer on resolution change.
    // Align to 64x64 CTU boundaries so AMD VCN4 HEVC writes exact coded==display dimensions
    // with zero right/bottom padding smear (1168x2532 -> 1152x2496, 0.05% aspect match).
    const uint32_t enc_w = (db.width >= 64) ? (db.width & ~63u) : (db.width & ~1u);
    const uint32_t enc_h = (db.height >= 64) ? (db.height & ~63u) : (db.height & ~1u);
    if (!enc_ctx_ || enc_w != enc_w_ || enc_h != enc_h_) {
      if (!init_encoder(enc_w, enc_h)) return false;
    }

    // 3. Allocate NV12 VA surface from encoder pool (in W7800 VRAM).
    AVFrame* frame = av_frame_alloc();
    if (!frame) return false;
    if (av_hwframe_get_buffer(hw_frames_ctx_, frame, 0) < 0) {
      av_frame_free(&frame);
      say_("hevc-stream: av_hwframe_get_buffer failed");
      return false;
    }
    const VASurfaceID dst_va = static_cast<VASurfaceID>(reinterpret_cast<uintptr_t>(frame->data[3]));

    // 4. Pure in-VRAM VA-API VPP: BGRA DMA-BUF -> NV12 VA surface (0 CPU copy).
    VARectangle src_rect{0, 0, static_cast<uint16_t>(db.width), static_cast<uint16_t>(db.height)};
    VARectangle dst_rect{0, 0, static_cast<uint16_t>(enc_w_), static_cast<uint16_t>(enc_h_)};
    VAProcPipelineParameterBuffer vpp_param{};
    vpp_param.surface = src_va_surface_;
    vpp_param.surface_region = &src_rect;
    vpp_param.output_region = &dst_rect;
    vpp_param.output_background_color = 0xff000000u;
    vpp_param.surface_color_standard = VAProcColorStandardNone;
    vpp_param.output_color_standard = VAProcColorStandardBT709;
    vpp_param.filter_flags = VA_FILTER_SCALING_FAST;

    VABufferID vpp_buf = VA_INVALID_ID;
    VAStatus vas = vaCreateBuffer(va_dpy_, vpp_ctx_, VAProcPipelineParameterBufferType,
                                  sizeof vpp_param, 1, &vpp_param, &vpp_buf);
    if (vas != VA_STATUS_SUCCESS) {
      av_frame_free(&frame);
      say_("hevc-stream: vaCreateBuffer(VPP) failed (%d)", vas);
      return false;
    }
    vas = vaBeginPicture(va_dpy_, vpp_ctx_, dst_va);
    if (vas == VA_STATUS_SUCCESS) vas = vaRenderPicture(va_dpy_, vpp_ctx_, &vpp_buf, 1);
    if (vas == VA_STATUS_SUCCESS) vas = vaEndPicture(va_dpy_, vpp_ctx_);
    if (vas == VA_STATUS_SUCCESS) vas = vaSyncSurface(va_dpy_, dst_va);
    vaDestroyBuffer(va_dpy_, vpp_buf);
    if (vas != VA_STATUS_SUCCESS) {
      av_frame_free(&frame);
      say_("hevc-stream: VPP render failed (%d)", vas);
      return false;
    }

    // 5. Pure in-VRAM VCN4 hardware HEVC encode with strictly monotonic 60Hz ticks
    // (prevents negative fMP4 packet durations when frames arrive <16.7ms apart).
    constexpr int64_t kTick120 = 750;
    const uint64_t now_ns = monotonic_ns();
    if (pts_origin_ns_ == 0) pts_origin_ns_ = now_ns;
    int64_t pts = static_cast<int64_t>(((now_ns - pts_origin_ns_) * 9ull) / 100000ull);
    if (frame_index_ == 0) {
      pts = 0;
    } else if (pts < last_pts_90k_ + kTick120) {
      pts = last_pts_90k_ + kTick120;
    }
    last_pts_90k_ = pts;
    ++frame_index_;
    frame->pts = pts;
    if (force_idr_.exchange(false, std::memory_order_acq_rel)) {
      frame->pict_type = AV_PICTURE_TYPE_I;
      frame->flags |= AV_FRAME_FLAG_KEY;
    }

    int rc = avcodec_send_frame(enc_ctx_, frame);
    av_frame_free(&frame);
    if (rc < 0) {
      say_("hevc-stream: avcodec_send_frame failed (%d)", rc);
      return false;
    }

    AVPacket* pkt = av_packet_alloc();
    if (!pkt) return false;
    size_t encoded_bytes = 0;
    while (true) {
      rc = avcodec_receive_packet(enc_ctx_, pkt);
      if (rc == AVERROR(EAGAIN) || rc == AVERROR_EOF) break;
      if (rc < 0) {
        say_("hevc-stream: avcodec_receive_packet failed (%d)", rc);
        break;
      }
      const bool is_key = (pkt->flags & AV_PKT_FLAG_KEY) != 0;
      encoded_bytes += static_cast<size_t>(pkt->size);
      pkt->stream_index = 0;
      if (pkt->pts == AV_NOPTS_VALUE) pkt->pts = pts;
      pkt->dts = pkt->pts;
      pkt->duration = 750;

      mux_buf_.clear();
      if (av_write_frame(fmt_ctx_, pkt) >= 0) {
        av_write_frame(fmt_ctx_, nullptr);
        avio_flush(fmt_ctx_->pb);
        if (!mux_buf_.empty()) {
          broadcast(is_key ? kKindKeyFrag : kKindFrag, mux_buf_.data(), mux_buf_.size(), is_key);
        }
      }
      av_packet_unref(pkt);
    }
    av_packet_free(&pkt);

    const auto t1 = std::chrono::steady_clock::now();
    const double enc_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    record_stats(draw_ms, enc_ms, encoded_bytes, db.in_place != 0);
    return true;
  }

  void stop() {
    if (!running_.exchange(false)) return;
    if (listen_fd_ >= 0) {
      shutdown(listen_fd_, SHUT_RDWR);
      close(listen_fd_);
      listen_fd_ = -1;
    }
    if (accept_thread_.joinable()) accept_thread_.join();
    {
      std::lock_guard<std::mutex> g(clients_mu_);
      for (auto& c : clients_) close(c.fd);
      clients_.clear();
    }
    destroy_encoder();
    if (src_va_surface_ != VA_INVALID_SURFACE && va_dpy_) {
      vaDestroySurfaces(va_dpy_, &src_va_surface_, 1);
      src_va_surface_ = VA_INVALID_SURFACE;
    }
    if (dmabuf_fd_ >= 0) {
      close(dmabuf_fd_);
      dmabuf_fd_ = -1;
    }
    if (hw_device_ctx_) av_buffer_unref(&hw_device_ctx_);
    if (vpp_ctx_ != VA_INVALID_ID && va_dpy_) {
      vaDestroyContext(va_dpy_, vpp_ctx_);
      vpp_ctx_ = VA_INVALID_ID;
    }
    if (vpp_cfg_ != VA_INVALID_ID && va_dpy_) {
      vaDestroyConfig(va_dpy_, vpp_cfg_);
      vpp_cfg_ = VA_INVALID_ID;
    }
    if (va_dpy_) {
      vaTerminate(va_dpy_);
      va_dpy_ = nullptr;
    }
    if (drm_fd_ >= 0) {
      close(drm_fd_);
      drm_fd_ = -1;
    }
    if (dmabuf_fd_ >= 0) {
      close(dmabuf_fd_);
      dmabuf_fd_ = -1;
    }
    if (listen_fd_ >= 0) {
      close(listen_fd_);
      listen_fd_ = -1;
    }
    if (!sock_path_.empty()) unlink(sock_path_.c_str());
  }

  static int avio_write_cb(void* opaque, uint8_t* buf, int buf_size) {
    auto* self = static_cast<HevcStream*>(opaque);
    if (buf_size > 0) {
      self->mux_buf_.insert(self->mux_buf_.end(), buf, buf + buf_size);
    }
    return buf_size;
  }

  bool import_dmabuf(const RvgDisplayDmaBuf& db) {
    if (src_va_surface_ != VA_INVALID_SURFACE) {
      vaDestroySurfaces(va_dpy_, &src_va_surface_, 1);
      src_va_surface_ = VA_INVALID_SURFACE;
    }
    if (dmabuf_fd_ >= 0) {
      close(dmabuf_fd_);
      dmabuf_fd_ = -1;
    }
    dmabuf_fd_ = db.fd;
    imported_gen_ = db.generation;

    VADRMPRIMESurfaceDescriptor prime{};
    prime.fourcc = VA_FOURCC_BGRA;
    prime.width = db.width;
    prime.height = db.height;
    prime.num_objects = 1;
    prime.objects[0].fd = dmabuf_fd_;
    prime.objects[0].size = static_cast<uint32_t>(db.allocation_size);
    prime.objects[0].drm_format_modifier = DRM_FORMAT_MOD_LINEAR;
    prime.num_layers = 1;
    prime.layers[0].drm_format = DRM_FORMAT_ARGB8888;
    prime.layers[0].num_planes = 1;
    prime.layers[0].object_index[0] = 0;
    prime.layers[0].offset[0] = static_cast<uint32_t>(db.offset);
    prime.layers[0].pitch[0] = db.row_pitch;

    VASurfaceAttrib attribs[2]{};
    attribs[0].type = VASurfaceAttribMemoryType;
    attribs[0].flags = VA_SURFACE_ATTRIB_SETTABLE;
    attribs[0].value.type = VAGenericValueTypeInteger;
    attribs[0].value.value.i = VA_SURFACE_ATTRIB_MEM_TYPE_DRM_PRIME_2;
    attribs[1].type = VASurfaceAttribExternalBufferDescriptor;
    attribs[1].flags = VA_SURFACE_ATTRIB_SETTABLE;
    attribs[1].value.type = VAGenericValueTypePointer;
    attribs[1].value.value.p = &prime;

    VAStatus vas = vaCreateSurfaces(va_dpy_, VA_RT_FORMAT_RGB32, db.width, db.height,
                                    &src_va_surface_, 1, attribs, 2);
    if (vas != VA_STATUS_SUCCESS) {
      say_("hevc-stream: vaCreateSurfaces(DRM_PRIME_2 %ux%u pitch=%u off=%llu size=%llu) failed (%d)",
           db.width, db.height, db.row_pitch, (unsigned long long)db.offset,
           (unsigned long long)db.allocation_size, vas);
      close(dmabuf_fd_);
      dmabuf_fd_ = -1;
      imported_gen_ = 0;
      return false;
    }
    say_("hevc-stream: imported Vulkan DMA-BUF gen=%llu (%ux%u, pitch=%u, in_place=%u, 0-copy VRAM)",
         (unsigned long long)db.generation, db.width, db.height, db.row_pitch, db.in_place);
    return true;
  }

  void destroy_encoder() {
    if (fmt_ctx_) {
      if (fmt_ctx_->pb) {
        av_freep(&fmt_ctx_->pb->buffer);
        avio_context_free(&fmt_ctx_->pb);
      }
      avformat_free_context(fmt_ctx_);
      fmt_ctx_ = nullptr;
      stream_ = nullptr;
    }
    if (enc_ctx_) avcodec_free_context(&enc_ctx_);
    if (hw_frames_ctx_) av_buffer_unref(&hw_frames_ctx_);
    enc_w_ = enc_h_ = 0;
  }

  bool init_encoder(uint32_t w, uint32_t h) {
    destroy_encoder();
    hw_frames_ctx_ = av_hwframe_ctx_alloc(hw_device_ctx_);
    if (!hw_frames_ctx_) return false;
    auto* fc = reinterpret_cast<AVHWFramesContext*>(hw_frames_ctx_->data);
    fc->format = AV_PIX_FMT_VAAPI;
    fc->sw_format = AV_PIX_FMT_NV12;
    fc->width = static_cast<int>(w);
    fc->height = static_cast<int>(h);
    fc->initial_pool_size = 8;
    if (av_hwframe_ctx_init(hw_frames_ctx_) < 0) {
      say_("hevc-stream: av_hwframe_ctx_init(%ux%u NV12) failed", w, h);
      destroy_encoder();
      return false;
    }

    const AVCodec* codec = avcodec_find_encoder_by_name("hevc_vaapi");
    if (!codec) {
      say_("hevc-stream: hevc_vaapi encoder not found");
      destroy_encoder();
      return false;
    }
    enc_ctx_ = avcodec_alloc_context3(codec);
    if (!enc_ctx_) {
      destroy_encoder();
      return false;
    }
    enc_ctx_->width = static_cast<int>(w);
    enc_ctx_->height = static_cast<int>(h);
    enc_ctx_->pix_fmt = AV_PIX_FMT_VAAPI;
    enc_ctx_->time_base = AVRational{1, 90000};
    enc_ctx_->framerate = AVRational{120, 1};
    enc_ctx_->gop_size = 120;
    enc_ctx_->max_b_frames = 0;
    enc_ctx_->color_primaries = AVCOL_PRI_BT709;
    enc_ctx_->color_trc = AVCOL_TRC_BT709;
    enc_ctx_->colorspace = AVCOL_SPC_BT709;
    enc_ctx_->color_range = AVCOL_RANGE_MPEG;
    enc_ctx_->flags |= AV_CODEC_FLAG_GLOBAL_HEADER;
    enc_ctx_->codec_tag = MKTAG('h', 'v', 'c', '1');
    enc_ctx_->hw_frames_ctx = av_buffer_ref(hw_frames_ctx_);

    av_opt_set(enc_ctx_->priv_data, "rc_mode", "CQP", 0);
    av_opt_set_int(enc_ctx_->priv_data, "qp", qp_, 0);
    av_opt_set_int(enc_ctx_->priv_data, "aud", 1, 0);
    av_opt_set_int(enc_ctx_->priv_data, "async_depth", 4, 0);

    int rc = avcodec_open2(enc_ctx_, codec, nullptr);
    if (rc < 0) {
      char errbuf[128]{};
      av_strerror(rc, errbuf, sizeof errbuf);
      say_("hevc-stream: avcodec_open2(hevc_vaapi %ux%u) failed: %s", w, h, errbuf);
      destroy_encoder();
      return false;
    }

    if (avformat_alloc_output_context2(&fmt_ctx_, nullptr, "mp4", nullptr) < 0 || !fmt_ctx_) {
      destroy_encoder();
      return false;
    }
    constexpr int kAvioBufSize = 64 * 1024;
    uint8_t* avio_buf = static_cast<uint8_t*>(av_malloc(kAvioBufSize));
    if (!avio_buf) {
      destroy_encoder();
      return false;
    }
    fmt_ctx_->pb = avio_alloc_context(avio_buf, kAvioBufSize, 1, this, nullptr, &avio_write_cb, nullptr);
    if (!fmt_ctx_->pb) {
      av_free(avio_buf);
      destroy_encoder();
      return false;
    }
    fmt_ctx_->flags |= AVFMT_FLAG_CUSTOM_IO | AVFMT_FLAG_FLUSH_PACKETS;

    stream_ = avformat_new_stream(fmt_ctx_, nullptr);
    if (!stream_) {
      destroy_encoder();
      return false;
    }
    stream_->id = 0;
    stream_->time_base = AVRational{1, 90000};
    if (avcodec_parameters_from_context(stream_->codecpar, enc_ctx_) < 0) {
      destroy_encoder();
      return false;
    }
    stream_->codecpar->codec_tag = MKTAG('h', 'v', 'c', '1');

    AVDictionary* opts = nullptr;
    av_dict_set(&opts, "movflags", "empty_moov+default_base_moof+frag_custom+omit_tfhd_offset", 0);
    mux_buf_.clear();
    rc = avformat_write_header(fmt_ctx_, &opts);
    av_dict_free(&opts);
    if (rc < 0) {
      char errbuf[128]{};
      av_strerror(rc, errbuf, sizeof errbuf);
      say_("hevc-stream: avformat_write_header failed: %s", errbuf);
      destroy_encoder();
      return false;
    }
    avio_flush(fmt_ctx_->pb);

    {
      std::lock_guard<std::mutex> g(clients_mu_);
      init_segment_ = mux_buf_;
      for (auto& c : clients_) {
        c.got_init = false;
        c.got_key = false;
      }
    }
    enc_w_ = w;
    enc_h_ = h;
    force_idr_.store(true, std::memory_order_release);
    say_("hevc-stream: hevc_vaapi initialized (%ux%u, hvc1 fMP4 init=%zu bytes)",
         enc_w_, enc_h_, init_segment_.size());
    return true;
  }

  static bool write_msg_nonblock(int fd, uint32_t kind, const uint8_t* data, size_t len) {
    uint32_t hdr[2] = {kind, static_cast<uint32_t>(len)};
    auto send_all = [&](const uint8_t* p, size_t n) -> bool {
      size_t off = 0;
      while (off < n) {
        ssize_t w = send(fd, p + off, n - off, MSG_NOSIGNAL);
        if (w < 0) {
          if (errno == EINTR) continue;
          if (errno == EAGAIN || errno == EWOULDBLOCK) {
            pollfd pfd{fd, POLLOUT, 0};
            if (poll(&pfd, 1, 50) <= 0) return false;
            continue;
          }
          return false;
        }
        if (w == 0) return false;
        off += static_cast<size_t>(w);
      }
      return true;
    };
    return send_all(reinterpret_cast<const uint8_t*>(hdr), sizeof hdr) &&
           (len == 0 || send_all(data, len));
  }

  void broadcast(uint32_t kind, const uint8_t* data, size_t len, bool is_key) {
    std::lock_guard<std::mutex> g(clients_mu_);
    for (auto it = clients_.begin(); it != clients_.end();) {
      bool ok = true;
      if (!it->got_init && !init_segment_.empty()) {
        ok = write_msg_nonblock(it->fd, kKindInit, init_segment_.data(), init_segment_.size());
        it->got_init = ok;
      }
      if (ok && (kind == kKindStats || it->got_key || is_key)) {
        if (is_key) it->got_key = true;
        ok = write_msg_nonblock(it->fd, kind, data, len);
      }
      if (!ok) {
        close(it->fd);
        it = clients_.erase(it);
      } else {
        ++it;
      }
    }
  }

  void accept_loop() {
    while (running_.load(std::memory_order_relaxed)) {
      int cfd = accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
      if (cfd < 0) {
        if (errno == EINTR) continue;
        if (!running_.load()) break;
        usleep(10000);
        continue;
      }
      int sndbuf = 4 * 1024 * 1024;
      setsockopt(cfd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf);
      {
        std::lock_guard<std::mutex> g(clients_mu_);
        Client c{cfd, false, false};
        if (!init_segment_.empty()) {
          if (write_msg_nonblock(cfd, kKindInit, init_segment_.data(), init_segment_.size())) {
            c.got_init = true;
          } else {
            close(cfd);
            continue;
          }
        }
        clients_.push_back(c);
      }
      force_idr_.store(true, std::memory_order_release);
      std::function<void()> cb;
      {
        std::lock_guard<std::mutex> g(cb_mu_);
        cb = on_client_join_;
      }
      if (cb) cb();
    }
  }

  void record_stats(double draw_ms, double enc_ms, size_t bytes, bool in_place) {
    const uint64_t now = monotonic_ns();
    if (stats_since_ns_ == 0) stats_since_ns_ = now;
    ++stats_frames_;
    stats_bytes_ += bytes;
    stats_draw_ms_ += draw_ms;
    stats_enc_ms_ += enc_ms;
    const uint64_t dt_ns = now - stats_since_ns_;
    if (dt_ns >= 2000000000ull) {
      const double secs = static_cast<double>(dt_ns) / 1e9;
      const double fps = static_cast<double>(stats_frames_) / secs;
      const double mbps = (static_cast<double>(stats_bytes_) * 8.0) / (secs * 1e6);
      const double avg_draw = stats_draw_ms_ / stats_frames_;
      const double avg_enc = stats_enc_ms_ / stats_frames_;
      char json[256];
      int n = snprintf(json, sizeof json,
                       "{\"fps\":%.1f,\"mbps\":%.2f,\"draw_ms\":%.2f,\"enc_ms\":%.2f,"
                       "\"w\":%u,\"h\":%u,\"in_place\":%d,\"codec\":\"HEVC VA-API 0-copy\"}",
                       fps, mbps, avg_draw, avg_enc, enc_w_, enc_h_, in_place ? 1 : 0);
      if (n > 0) {
        broadcast(kKindStats, reinterpret_cast<const uint8_t*>(json), static_cast<size_t>(n), false);
      }
      say_("hevc-stream: %.1f fps, %.2f Mbps, draw=%.2fms vpp+hevc=%.2fms (%ux%u, in_place=%d)",
           fps, mbps, avg_draw, avg_enc, enc_w_, enc_h_, in_place ? 1 : 0);
      stats_since_ns_ = now;
      stats_frames_ = 0;
      stats_bytes_ = 0;
      stats_draw_ms_ = 0;
      stats_enc_ms_ = 0;
    }
  }

  struct Client { int fd = -1; bool got_init = false; bool got_key = false; };
  static uint64_t monotonic_ns() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL + static_cast<uint64_t>(ts.tv_nsec);
  }

  void (*say_)(const char* fmt, ...) = nullptr;
  std::string sock_path_;
  uint32_t qp_ = 22;
  int drm_fd_ = -1;
  VADisplay va_dpy_ = nullptr;
  VAConfigID vpp_cfg_ = VA_INVALID_ID;
  VAContextID vpp_ctx_ = VA_INVALID_ID;
  VASurfaceID src_va_surface_ = VA_INVALID_SURFACE;
  int dmabuf_fd_ = -1;
  uint64_t imported_gen_ = 0;
  uint64_t pts_origin_ns_ = 0;
  int64_t last_pts_90k_ = -750;
  AVBufferRef* hw_device_ctx_ = nullptr;
  AVBufferRef* hw_frames_ctx_ = nullptr;
  AVCodecContext* enc_ctx_ = nullptr;
  AVFormatContext* fmt_ctx_ = nullptr;
  AVStream* stream_ = nullptr;
  uint32_t enc_w_ = 0;
  uint32_t enc_h_ = 0;
  std::vector<uint8_t> mux_buf_;
  std::vector<uint8_t> init_segment_;
  int64_t frame_index_ = 0;
  std::atomic<bool> force_idr_{true};

  int listen_fd_ = -1;
  std::atomic<bool> running_{false};
  std::thread accept_thread_;
  std::mutex clients_mu_;
  std::vector<Client> clients_;
  std::mutex cb_mu_;
  std::function<void()> on_client_join_;

  uint64_t stats_since_ns_ = 0;
  uint64_t stats_frames_ = 0;
  uint64_t stats_bytes_ = 0;
  double stats_draw_ms_ = 0;
  double stats_enc_ms_ = 0;
};

#else

#include <cstdint>
#include <functional>
#include <string>

class HevcStream {
 public:
  explicit HevcStream(void (*say)(const char* fmt, ...)) { (void)say; }
  bool start(const std::string&, uint32_t = 22) { return false; }
  void set_on_client_join(std::function<void()>) {}
  void request_idr() {}
  uint64_t known_generation() const { return 0; }
  bool has_clients() { return false; }
  void stop() {}
};

#endif
