{
  lib,
  stdenv,
  glibc,
  hostPlatform,
  dir,
  testPlatform ? "asterinas",
  rsmModuleDir ? null,
  extraAttrs ? { },
  extraBuildInputs ? [ ],
}:
stdenv.mkDerivation (
  {
    pname = "${dir}-test";
    version = "0.1.0";
    src = lib.fileset.toSource {
      root = ./../../src/regression;
      fileset = lib.fileset.unions [
        ./../../src/regression/common
        ./../../src/regression/${dir}
      ];
    };

    HOST_PLATFORM = "${hostPlatform.system}";
    TEST_PLATFORM = "${testPlatform}";

    # Modules for the RSM test, when the caller supplied a directory of them.
    # The test skips its module half without it, so the derivation stays
    # buildable without an RSM toolchain on the host.
    RSM_MODULE_DIR = if rsmModuleDir == null then "" else "${rsmModuleDir}";

    CC = "${stdenv.cc.targetPrefix}cc";

    buildInputs = [
      glibc
      glibc.static
    ]
    ++ extraBuildInputs;
    buildCommand = ''
      mkdir -p $out
      make --no-print-directory BUILD_DIR=$(mktemp -d) OUTPUT_DIR=$out -C "$src/${dir}"
    '';
  }
  // extraAttrs
)
