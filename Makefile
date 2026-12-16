CC = gcc
RUSTC = rustc
CFLAGS ?= -O2
WARN = -std=c11 -Wall -Wextra -Werror -Wformat=2 -Wshadow
PREFIX ?= /usr/local
DESTDIR ?=
.PHONY: all test clean install uninstall
all: build/lwc
build:
	mkdir -p build
build/%.o: src/%.c src/lwc.h | build
	$(CC) $(CFLAGS) $(WARN) -fPIC -fstack-protector-strong -c $< -o $@
build/liblwc.a: build/driver.o build/pe.o build/winapi.o
	ar rcs $@ $^
build/lwc: src/main.rs build/liblwc.a
	$(RUSTC) --edition=2024 -D warnings -C opt-level=3 -C link-arg=-Wl,-z,relro,-z,now,-z,noexecstack -L native=build -l static=lwc $< -o $@
build/fixture.o: tests/fixture.S | build
	as --64 $< -o $@
build/fixture.exe: build/fixture.o
	objcopy -O binary --only-section=.text $< $@
build/test: tests/test.c src/pe.c src/winapi.c src/lwc.h | build
	$(CC) $(CFLAGS) $(WARN) tests/test.c src/pe.c src/winapi.c -o $@
test: build/lwc build/fixture.exe build/test
	./build/test
install: build/lwc
	install -Dm755 build/lwc "$(DESTDIR)$(PREFIX)/bin/lwc"
uninstall:
	rm -f "$(DESTDIR)$(PREFIX)/bin/lwc"
clean:
	rm -rf build
