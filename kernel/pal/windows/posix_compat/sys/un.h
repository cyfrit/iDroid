// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <sys/socket.h>
struct sockaddr_un {
  sa_family_t sun_family;
  char sun_path[108];
};
