# SPDX-License-Identifier: MPL-2.0

EXTRA_C_FLAGS := -static

include ../common/Makefile

# The module the test loads through `SYS_RSM`.
#
# The kernel carries no module of its own, and this tree carries no RSM bytes
# either: the format is not stable yet, so committing a module would commit the
# format. Instead, `RSM_MODULE_DIR` names a directory produced by the RSM
# toolchain (`cargo rsmc --manifest-path examples/rsm-observer/Cargo.toml -o
# observer.rsm`). Its contents are explicit prerequisites of `all`, so the image
# is rebuilt when they change and a missing module is a missing file rather than
# a stale one. Without the variable the test skips its module half.
RSM_MODULE_DIR ?=
RSM_MODULES := $(wildcard $(RSM_MODULE_DIR)/*.rsm)
RSM_OUTPUTS := $(addprefix $(OBJ_OUTPUT_DIR)/,$(notdir $(RSM_MODULES)))

all: $(RSM_OUTPUTS)

$(OBJ_OUTPUT_DIR)/%.rsm: $(RSM_MODULE_DIR)/%.rsm | $(OBJ_OUTPUT_DIR)
	@cp $< $@
