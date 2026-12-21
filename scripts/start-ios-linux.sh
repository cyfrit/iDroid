#!/usr/bin/env bash
set -euo pipefail

# Stop any previous instance cleanly
pkill -KILL -f '^/home/gpu/idroid/repo/build/x86_64/ikernel --root /home/gpu/idroid/data/root ' || true
pkill -TERM -f '^python3 /home/gpu/idroid/repo/tools/web_panel[.]py ' || true
gpu_pattern='^/home/gpu/idroid/repo/build/gpu/linux-x86_64/bin/gpu-host .* @idroid-gpu$'
if pgrep -f "$gpu_pattern" >/dev/null; then
  pkill -TERM -f "$gpu_pattern" || true
  sleep 1
  pkill -KILL -f "$gpu_pattern" || true
fi
rm -f /tmp/idroid-hevc.sock

if [ "${1:-}" = "stop" ]; then
  echo "Stopped iDroid."
  exit 0
fi

ulimit -n 65536 || true
mkdir -p ~/idroid/logs ~/idroid/gpu-home/tmp

PIN_CPUS="${IDROID_PIN_CPUS:-0-15}"
GUEST_NCPU="${IDROID_NCPU:-8}"

# 1. Start gpu-host on AMD Radeon Pro W7800 (RADV) with zero-copy DMA-BUF -> VA-API HEVC
HOME=/home/gpu/idroid/gpu-home \
TMPDIR=/home/gpu/idroid/gpu-home/tmp \
IDROID_DRM_DEVICE=/dev/dri/renderD129 \
VK_ICD_FILENAMES=/usr/share/vulkan/icd.d/radeon_icd.json \
nohup taskset -c "$PIN_CPUS" /home/gpu/idroid/repo/build/gpu/linux-x86_64/bin/gpu-host \
  --stream-hevc /tmp/idroid-hevc.sock \
  --hevc-qp 22 \
  --mode 1170x2532 \
  --surface-ram 4096 \
  @idroid-gpu \
  > ~/idroid/logs/gpu-host.log 2>&1 < /dev/null &

for i in $(seq 1 100); do
  if grep -q "listening on @idroid-gpu" ~/idroid/logs/gpu-host.log 2>/dev/null; then
    break
  fi
  sleep 0.1
done
grep -q "listening on @idroid-gpu" ~/idroid/logs/gpu-host.log || {
  echo "gpu-host failed to start!"
  cat ~/idroid/logs/gpu-host.log
  exit 1
}

# 2. Start WebUI on 0.0.0.0:8080 (H.265 stream + multi-window + lossless recording)
nohup taskset -c "$PIN_CPUS" python3 /home/gpu/idroid/repo/tools/web_panel.py \
  --bind 0.0.0.0 \
  --port 8080 \
  --hevc-sock /tmp/idroid-hevc.sock \
  --panel-host 127.0.0.1 \
  --panel-port 27042 \
  > ~/idroid/logs/webui.log 2>&1 < /dev/null &

# 2.5 Sync Wi-Fi primary service (dev.idroid.en0) in SystemConfiguration preferences
~/idroid/fwprep wifi --root /home/gpu/idroid/data/root || true

# 3. Boot iOS with 8-core guest topology, 120Hz refresh, THP on AOT + JIT
cd ~/idroid/data
IDROID_AOT_THP="${IDROID_AOT_THP:-1}" \
IDROID_JIT_THP="${IDROID_JIT_THP:-1}" \
IDROID_NCPU="$GUEST_NCPU" \
IDROID_JIT_AOT_FILE=/home/gpu/idroid/data/jit_aot_cache.bin \
IDROID_AOT_IMAGE=/home/gpu/idroid/data/idroid_aot_v1.bin \
nohup taskset -c "$PIN_CPUS" /home/gpu/idroid/repo/build/x86_64/ikernel \
  --root /home/gpu/idroid/data/root \
  --refresh "${IDROID_REFRESH:-120}" \
  --gpu @idroid-gpu \
  --gpu-not cameracaptured \
  --system-env CA_DISABLE_PRECOMPILED_PIPELINES=1 \
  --system-env CA_DISABLE_COMPRESSED_CG_IMAGES=1 \
  --panel-port 27042 \
  /sbin/launchd \
  > ~/idroid/logs/boot.log 2>&1 < /dev/null &

echo "Started gpu-host, WebUI (http://0.0.0.0:8080/), and ikernel (cpus=$PIN_CPUS, guest_ncpu=$GUEST_NCPU)!"
