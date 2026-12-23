BUILD_DIR ?= build
BIN_DIR   ?= bin
UPSTREAM  ?= upstream

.PHONY: all gui core test sync-upstream clean

all: gui core
	@echo "All done! Launch with ./$(BIN_DIR)/injciv6-linux-gui"

gui:
	@if [ ! -f "$(UPSTREAM)/inc/injciv6_ipc.h" ]; then \
		echo "Error: $(UPSTREAM)/ submodule is not initialized. Run: git submodule update --init --recursive"; \
		exit 1; \
	fi
	@if command -v ninja >/dev/null 2>&1; then \
		cmake -S . -B $(BUILD_DIR) -G Ninja -DCMAKE_BUILD_TYPE=Release; \
	else \
		cmake -S . -B $(BUILD_DIR) -DCMAKE_BUILD_TYPE=Release; \
	fi
	cmake --build $(BUILD_DIR) --parallel
	@echo "Linux GUI build done -> $(BIN_DIR)/injciv6-linux-gui"

core:
	@if [ ! -f "$(UPSTREAM)/Makefile" ]; then \
		echo "Error: $(UPSTREAM)/ submodule is not initialized. Run: git submodule update --init --recursive"; \
		exit 1; \
	fi
	$(MAKE) -C $(UPSTREAM) core
	@mkdir -p $(BIN_DIR)
	cp -f $(UPSTREAM)/bin/hookdll64.dll $(UPSTREAM)/bin/injector64.exe $(BIN_DIR)/
	@echo "Core DLL & injector copied -> $(BIN_DIR)/"

test: gui
	ctest --test-dir $(BUILD_DIR) --output-on-failure -V

sync-upstream:
	git submodule update --init --remote $(UPSTREAM)
	@echo "Upstream submodule updated. Review changes with 'git diff $(UPSTREAM)' and run 'make all test'."

clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)
	@if [ -f "$(UPSTREAM)/Makefile" ]; then $(MAKE) -C $(UPSTREAM) clean; fi
	@echo "Clean done!"
