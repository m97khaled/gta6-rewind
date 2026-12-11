PS5_HOST ?= ps5
PS5_PORT ?= 9021
REPO_BASE_URL ?= https://raw.githubusercontent.com/m97khaled/gta6-rewind/main
REPO_AUTHOR ?= m97khaled
REPO_SOURCE_URL ?= https://github.com/m97khaled/gta6-rewind

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

HOST_CC ?= clang

ELF     := gta6-rewind.elf
VERSION := 3.4.7

CFLAGS  := -Wall -Wextra -Werror -Wno-overlength-strings -O2 -g
LDFLAGS :=
LDLIBS  := -lpthread -Wl,--no-as-needed -lSceIpmi -lSceUserService -lSceSystemService -lSceAppInstUtil -lSceNet -Wl,--as-needed

SRCS := src/main.c
HDRS := src/webui.h src/tile_icon_png.h

RELEASE_NOTES := \#\# v3.4.7\n- Upgraded TV / Controller Layout to true 10-foot living-room sizing (1440px container, 960px modals, 18.5px+ body, 21px card titles, 54px+ buttons & icons, 24px protective Delete gap, 60x34px switches, glowing 3px neon DualSense focus rings).\n- Moved PS5 Media Tile status & Reinstall button into Settings -> Advanced & Diagnostics to keep Everyday Settings clean.\n- Zero backend logic changes from verified v3.4.6 (auto-installed GTAR00001 Media tile + ptwalk_dmap Live Rewind).

.PHONY: all clean deploy pldmgr-repo

all: $(ELF) icon0.png pldmgr-repo

src/tile_icon_png.h: tools/gen_icon_png.c icon.svg
	$(HOST_CC) -O2 -Wall -Wextra -Werror tools/gen_icon_png.c -lm -ldl -o /tmp/gen_icon_png && \
	/tmp/gen_icon_png icon0.png src/tile_icon_png.h && \
	rm -f /tmp/gen_icon_png

icon0.png: src/tile_icon_png.h
	@test -f icon0.png

$(ELF): $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRCS) $(LDLIBS)

pldmgr-repo: $(ELF) icon.svg
	@B64=$$(base64 -w 0 icon.svg); \
	printf '{"icons":{"gta6-rewind":"data:image/svg+xml;base64,%s"}}\n' "$$B64" > icons.json
	@SHA=$$(sha256sum $(ELF) | awk '{print $$1}'); \
	SIZE=$$(stat -c %s $(ELF)); \
	printf '{\n  "name": "GTA VI Rewind",\n  "icons_url": "$(REPO_BASE_URL)/icons.json",\n  "payloads": [\n    {\n      "id": "gta6-rewind",\n      "name": "GTA VI Rewind",\n      "filename": "gta6-rewind.elf",\n      "url": "$(REPO_BASE_URL)/gta6-rewind.elf",\n      "version": "$(VERSION)",\n      "category": "Game Mods",\n      "description": "Live mid-session RAM & manual save rewind tool for GTA VI (PPSA38500).",\n      "author": "$(REPO_AUTHOR)",\n      "icon_key": "gta6-rewind",\n      "source": "$(REPO_SOURCE_URL)",\n      "details_url": "$(REPO_BASE_URL)/README.md",\n      "release_notes": "%s",\n      "sha256": "%s",\n      "size": %s\n    }\n  ]\n}\n' '$(RELEASE_NOTES)' "$$SHA" "$$SIZE" > payloads.json; \
	echo "Generated root payloads.json & icons.json (sha256=$$SHA)"

clean:
	rm -f $(ELF) icon0.png src/tile_icon_png.h icons.json payloads.json

deploy: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $(ELF)
