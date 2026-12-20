#!/bin/sh

# SPDX-License-Identifier: MPL-2.0

set -e

echo "rsm: starting rsm_test"
./rsm_test
echo "rsm: rsm_test exited 0"
echo "rsm: starting rsm_bench"
./rsm_bench
echo "rsm: starting heap_test"
./heap_test

# The function hooks only exist in a kernel built with `FEATURES=rsm-hooks`, which
# generates the instrumented source tree at build time. Ask the catalog rather than
# the build system: what the test needs is a non-empty one, and an empty catalog
# here is a build without the feature rather than a failure of the code.
#
# It is asked by reading the file, not by checking its size: `/proc/rsm/hooks` is
# generated on read, so it reports a size of zero however much it lists.
if [ -n "$(grep -v '^#' /proc/rsm/hooks 2>/dev/null | head -n 1)" ]; then
	echo "rsm: starting function_hooks_test"
	./function_hooks_test
else
	echo "rsm: no instrumented hooks in this kernel; build with FEATURES=rsm-hooks to run function_hooks_test"
fi
