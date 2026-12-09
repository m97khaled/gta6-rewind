PS5_HOST ?= ps5
PS5_PORT ?= 9021
REPO_BASE_URL ?= http://192.168.1.122:8000

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

ELF     := gta6-rewind.elf
VERSION := 3.2.0
REPO    := pldmgr_repo

CFLAGS  := -Wall -Wextra -Werror -Wno-overlength-strings -O2 -g
LDFLAGS :=
LDLIBS  := -lpthread

SRCS := src/main.c
HDRS := src/webui.h

ICON_SVG := <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><defs><linearGradient id="vc" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="\#ff3b9a"/><stop offset="100%" stop-color="\#00e5ff"/></linearGradient></defs><rect width="128" height="128" rx="26" fill="\#0d1117"/><rect x="5" y="5" width="118" height="118" rx="22" fill="none" stroke="url(\#vc)" stroke-width="2.5" opacity=".45"/><path d="M37 37A38 38 0 1 1 27 74" fill="none" stroke="url(\#vc)" stroke-width="9" stroke-linecap="round"/><polygon points="25,49 30,26 48,44" fill="\#ff3b9a"/><text x="65" y="75" text-anchor="middle" font-family="system-ui,-apple-system,sans-serif" font-size="35" font-weight="900" letter-spacing="-1" fill="\#f8fafc">VI</text><polygon points="64,86 70,92 64,98 58,92" fill="url(\#vc)"/></svg>

.PHONY: all clean deploy pldmgr-repo

all: $(ELF) pldmgr-repo

$(ELF): $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRCS) $(LDLIBS)

pldmgr-repo: $(ELF)
	@mkdir -p $(REPO)
	@cp -f $(ELF) $(REPO)/$(ELF)
	@printf '%s' '$(ICON_SVG)' > $(REPO)/icon.svg
	@B64=$$(base64 -w 0 $(REPO)/icon.svg); \
	printf '{"icons":{"gta6-rewind":"data:image/svg+xml;base64,%s"}}\n' "$$B64" > $(REPO)/icons.json
	@SHA=$$(sha256sum $(REPO)/$(ELF) | awk '{print $$1}'); \
	SIZE=$$(stat -c %s $(REPO)/$(ELF)); \
	printf '{\n  "name": "GTA VI Rewind",\n  "icons_url": "icons.json",\n  "payloads": [\n    {\n      "id": "gta6-rewind",\n      "name": "GTA VI Rewind",\n      "filename": "gta6-rewind.elf",\n      "url": "$(REPO_BASE_URL)/gta6-rewind.elf",\n      "version": "$(VERSION)",\n      "category": "Game Mods",\n      "description": "Live mid-session RAM & manual save rewind daemon for GTA VI (PPSA38500).",\n      "author": "Local",\n      "icon_key": "gta6-rewind",\n      "sha256": "%s",\n      "size": %s\n    }\n  ]\n}\n' "$$SHA" "$$SIZE" > $(REPO)/payloads.json
	@echo "Generated $(REPO)/ (sha256=$$(sha256sum $(REPO)/$(ELF) | awk '{print $$1}'))"

clean:
	rm -f $(ELF) $(REPO)/$(ELF) $(REPO)/icon.svg $(REPO)/icons.json $(REPO)/payloads.json
	@rmdir $(REPO) 2>/dev/null || true

deploy: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $(ELF)
