// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include_next <errno.h>
#ifndef ENODATA
#define ENODATA 1001
#endif
#ifndef ENOTSUP
#define ENOTSUP 1002
#endif
#ifndef EOPNOTSUPP
#define EOPNOTSUPP 1002
#endif
#ifndef EPFNOSUPPORT
#define EPFNOSUPPORT 1003
#endif
#ifndef EAFNOSUPPORT
#define EAFNOSUPPORT 1004
#endif
#ifndef EADDRINUSE
#define EADDRINUSE 1005
#endif
#ifndef EADDRNOTAVAIL
#define EADDRNOTAVAIL 1006
#endif
#ifndef ENETDOWN
#define ENETDOWN 1007
#endif
#ifndef ENETUNREACH
#define ENETUNREACH 1008
#endif
#ifndef ECONNABORTED
#define ECONNABORTED 1009
#endif
#ifndef ECONNRESET
#define ECONNRESET 1010
#endif
#ifndef ENOBUFS
#define ENOBUFS 1011
#endif
#ifndef EISCONN
#define EISCONN 1012
#endif
#ifndef ENOTCONN
#define ENOTCONN 1013
#endif
#ifndef ESHUTDOWN
#define ESHUTDOWN 1014
#endif
#ifndef ETOOMANYREFS
#define ETOOMANYREFS 1015
#endif
#ifndef ETIMEDOUT
#define ETIMEDOUT 1016
#endif
#ifndef ECONNREFUSED
#define ECONNREFUSED 1017
#endif
#ifndef EHOSTDOWN
#define EHOSTDOWN 1018
#endif
#ifndef EHOSTUNREACH
#define EHOSTUNREACH 1019
#endif
#ifndef EALREADY
#define EALREADY 1020
#endif
#ifndef EINPROGRESS
#define EINPROGRESS 1021
#endif
#ifndef ESTALE
#define ESTALE 1022
#endif
#ifndef EDQUOT
#define EDQUOT 1023
#endif
#ifndef ENOTSOCK
#define ENOTSOCK 1024
#endif
#ifndef EDESTADDRREQ
#define EDESTADDRREQ 1025
#endif
#ifndef EMSGSIZE
#define EMSGSIZE 1026
#endif
#ifndef EPROTOTYPE
#define EPROTOTYPE 1027
#endif
#ifndef ENOPROTOOPT
#define ENOPROTOOPT 1028
#endif
#ifndef EPROTONOSUPPORT
#define EPROTONOSUPPORT 1029
#endif
#ifndef ESOCKTNOSUPPORT
#define ESOCKTNOSUPPORT 1030
#endif
#ifndef ELOOP
#define ELOOP 1031
#endif
#ifndef EWOULDBLOCK
#define EWOULDBLOCK EAGAIN
#endif
