BUILD_DIR := build

CXX := i686-w64-mingw32-g++-win32
STRIP := i686-w64-mingw32-strip

COMMON_DEFS := -DUNICODE -D_UNICODE -DWINVER=0x0601 -D_WIN32_WINNT=0x0601
COMMON_CXXFLAGS := -std=gnu++17 -O2 -Wall -Wextra -Wno-unused-parameter $(COMMON_DEFS)
COMMON_LDFLAGS := -static-libgcc -static-libstdc++

DLL := $(BUILD_DIR)/DbKeyProbe.dll
EXE := $(BUILD_DIR)/DbKeyProbeInjector.exe

.PHONY: all clean release strip

all: $(DLL) $(EXE)

release: clean all strip

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(DLL): DbKeyProbe/DbKeyProbe.cpp DbKeyProbe/DbKeyProbe.h | $(BUILD_DIR)
	$(CXX) $(COMMON_CXXFLAGS) -DBKEYPROBE_EXPORTS -shared -o $@ DbKeyProbe/DbKeyProbe.cpp $(COMMON_LDFLAGS) -Wl,--subsystem,windows

$(EXE): DbKeyProbeInjector/DbKeyProbeInjector.cpp | $(BUILD_DIR)
	$(CXX) $(COMMON_CXXFLAGS) -municode -o $@ DbKeyProbeInjector/DbKeyProbeInjector.cpp $(COMMON_LDFLAGS) -Wl,--subsystem,console

strip: $(DLL) $(EXE)
	$(STRIP) --strip-unneeded $(DLL) $(EXE)

clean:
	rm -f $(DLL) $(EXE)
