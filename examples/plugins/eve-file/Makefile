CC ?= cc
PKG_CONFIG ?= pkg-config

TARGET := $(shell $(CC) -dumpmachine)
ifneq (,$(findstring mingw,$(TARGET)))
PLUGIN := eve-file.dll
PLUGIN_CFLAGS :=
PLUGIN_LDFLAGS := -static -Wl,--exclude-all-symbols
else
PLUGIN := eve-file.so
PLUGIN_CFLAGS := -fPIC -fvisibility=hidden
PLUGIN_LDFLAGS := -static-libgcc -Wl,-z,defs,--version-script=eve-file.map
endif

all: $(PLUGIN)

$(PLUGIN): eve-file.c eve-file.map
	$(PKG_CONFIG) --print-errors --exists suricata
	$(CC) $(CPPFLAGS) $(CFLAGS) $(PLUGIN_CFLAGS) \
		$$($(PKG_CONFIG) --cflags suricata) -shared $(LDFLAGS) $(PLUGIN_LDFLAGS) \
		-o $@ $< $$($(PKG_CONFIG) --libs suricata)

clean:
	$(RM) eve-file.dll eve-file.so

.PHONY: all clean
