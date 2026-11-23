# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Purpose: Build the C K-ZTOP API quickstart (C99, libcurl + OpenSSL, cJSON source included).
#
#   make            build ./quickstart
#   make clean
# libcurl and OpenSSL flags come from pkg-config; override CURL_CFLAGS/CURL_LIBS etc. if needed.

CC      ?= cc
CFLAGS  ?= -O2 -g
# always used, also when CFLAGS is given on the command line
BASE_CFLAGS = -std=c99 -Wall -Wextra -Ithird_party/cjson
PKG_CONFIG ?= pkg-config

CURL_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags libcurl 2>/dev/null)
CURL_LIBS   ?= $(shell $(PKG_CONFIG) --libs libcurl 2>/dev/null || echo -lcurl)
SSL_CFLAGS  ?= $(shell $(PKG_CONFIG) --cflags openssl 2>/dev/null)
SSL_LIBS    ?= $(shell $(PKG_CONFIG) --libs openssl 2>/dev/null || echo -lssl -lcrypto)

SRCS = quickstart.c ztop_api.c ztop_http.c third_party/cjson/cJSON.c
OBJS = $(SRCS:.c=.o)
EXE  = quickstart$(if $(filter Windows_NT,$(OS)),.exe,)

all: $(EXE)

$(EXE): $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $(OBJS) $(CURL_LIBS) $(SSL_LIBS)

%.o: %.c ztop_api.h ztop_http.h
	$(CC) $(BASE_CFLAGS) $(CFLAGS) $(CURL_CFLAGS) $(SSL_CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) quickstart quickstart.exe

.PHONY: all clean
