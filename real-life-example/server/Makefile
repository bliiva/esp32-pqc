# PQ Examples Makefile
CC       = gcc
WOLFSSL_LOCAL_DIR = ../wolfssl
CFLAGS   = -Wall -I$(WOLFSSL_LOCAL_DIR)
LIBS     = -L$(WOLFSSL_LOCAL_DIR)/src/.libs -lm

# option variables
DYN_LIB         = -lwolfssl
STATIC_LIB      = $(WOLFSSL_LOCAL_DIR)/src/.libs/libwolfssl.a
DEBUG_FLAGS     = -g -DDEBUG
DEBUG_INC_PATHS = -MD
OPTIMIZE        = -Os

# Options
#CFLAGS+=$(DEBUG_FLAGS)
CFLAGS+=$(OPTIMIZE)
LIBS+=$(DYN_LIB) -Wl,-rpath,$(abspath $(WOLFSSL_LOCAL_DIR)/src/.libs)
#LIBS+=$(STATIC_LIB)
#LIBS+=$(DYN_LIB)

# build targets
SRC=$(wildcard *.c)
TARGETS=$(patsubst %.c, %, $(SRC))
TARGETS := $(filter-out generate-slhdsa-certs,$(TARGETS))

generate-slhdsa-certs: CFLAGS += $(OQS_CFLAGS)
generate-slhdsa-certs: LIBS += $(OQS_LIBS)

.PHONY: clean all

all: $(TARGETS)

debug: CFLAGS+=$(DEBUG_FLAGS)
debug: all

# build template
%: %.c
	$(CC) -o $@ $< $(CFLAGS) $(LIBS)

clean:
	rm -f $(TARGETS)
