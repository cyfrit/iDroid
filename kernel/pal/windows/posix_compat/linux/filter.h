// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <cstdint>
struct sock_filter { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; };
struct sock_fprog { unsigned short len; struct sock_filter* filter; };
