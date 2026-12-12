{
  description = "Conduit Flutter development shell";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
    in
    {
      devShells = forAllSystems (system:
        let
          pkgs = import nixpkgs {
            inherit system;
            config = {
              android_sdk.accept_license = true;
              allowUnfree = true;
            };
          };

          flutterSdk = pkgs.stdenv.mkDerivation rec {
            pname = "flutter";
            version = "3.47.8";

            src = pkgs.fetchurl {
              url = "https://storage.googleapis.com/flutter_infra_release/releases/stable/linux/flutter_linux_${version}-stable.tar.xz";
              hash = "sha256-uvfcxaPbumD+hjv0k6bPIDGVYh93huqlobugLNDYfdI=";
            };

            sourceRoot = "flutter";

            installPhase = ''
              runHook preInstall

              mkdir -p "$out"
              cp -R . "$out/"
              chmod -R u+w "$out"
              ln -sfn "$out/bin/cache/dart-sdk/bin/dart" "$out/bin/dart"

              runHook postInstall
            '';
          };

          gradle = pkgs.stdenv.mkDerivation rec {
            pname = "gradle";
            version = "8.14.3";

            src = pkgs.fetchurl {
              url = "https://services.gradle.org/distributions/gradle-${version}-bin.zip";
              hash = "sha256-vXEQIhNJMGCVbsIp2Ua+7lcVjb2J0OYrkbyg+ixfNTE=";
            };

            nativeBuildInputs = [ pkgs.makeWrapper pkgs.unzip ];
            sourceRoot = "gradle-${version}";

            installPhase = ''
              runHook preInstall

              mkdir -p "$out"
              cp -R . "$out/"
              patchShebangs "$out/bin"
              wrapProgram "$out/bin/gradle" --set JAVA_HOME "${pkgs.jdk17}/lib/openjdk"

              runHook postInstall
            '';
          };

          dockerCli = pkgs.docker-client or pkgs.docker;
          androidBuildToolsVersion = "36.0.0";
          androidNdkVersion = "28.2.13676358";
          androidPluginNdkVersion = "27.0.12077973";
          androidComposition = pkgs.androidenv.composeAndroidPackages {
            cmdLineToolsVersion = "21.0";
            platformToolsVersion = "latest";
            buildToolsVersions = [
              androidBuildToolsVersion
              "35.0.0"
            ];
            platformVersions = [
              "36"
              "35"
              "34"
            ];
            includeNDK = true;
            ndkVersions = [
              androidNdkVersion
              androidPluginNdkVersion
            ];
            includeCmake = true;
            cmakeVersions = [ "3.22.1" ];
            abiVersions = [
              "armeabi-v7a"
              "arm64-v8a"
              "x86_64"
            ];
            includeEmulator = false;
            includeSystemImages = false;
            extraLicenses = [
              "android-googletv-license"
              "android-googlexr-license"
              "android-sdk-arm-dbt-license"
              "android-sdk-license"
              "android-sdk-preview-license"
              "google-gdk-license"
              "intel-android-extra-license"
              "intel-android-sysimage-license"
              "microxr-sysimage-license"
              "mips-android-sysimage-license"
            ];
          };
          androidSdk = androidComposition.androidsdk;
          androidSdkRoot = "${androidSdk}/libexec/android-sdk";
          androidNdkRoot = "${androidSdkRoot}/ndk/${androidNdkVersion}";
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              flutterSdk
              gradle
              androidSdk
              jdk17
              git
              curl
              autoconf
              autogen
              automake
              bison
              dpkg
              file
              flex
              gawk
              gcc
              gettext
              gnumake
              gnupg
              gperf
              intltool
              libtool
              lrzip
              lz4
              lzip
              lzop
              m4
              patch
              patchelf
              perl
              rsync
              scons
              wget
              unzip
              zip
              xz
              zstd
              jq
              pkg-config
              (python3.withPackages (pythonPackages: with pythonPackages; [
                pip
                setuptools
                wheel
              ]))
              dockerCli
            ];

            FLUTTER_ROOT = flutterSdk;
            JAVA_HOME = "${pkgs.jdk17}/lib/openjdk";
            ANDROID_HOME = androidSdkRoot;
            ANDROID_SDK_ROOT = androidSdkRoot;
            ANDROID_NDK_HOME = androidNdkRoot;
            ANDROID_NDK_ROOT = androidNdkRoot;
            NDK = androidNdkRoot;
            FLUTTER_SUPPRESS_ANALYTICS = "true";
            GIT_CONFIG_COUNT = "1";
            GIT_CONFIG_KEY_0 = "safe.directory";
            GIT_CONFIG_VALUE_0 = flutterSdk;

            shellHook = ''
              conduit_flutter_root="$HOME/.cache/conduit/flutter/${flutterSdk.version}"

              if [ ! -x "$conduit_flutter_root/bin/flutter" ]; then
                conduit_flutter_tmp="$conduit_flutter_root.tmp.$$"
                rm -rf "$conduit_flutter_tmp"
                mkdir -p "$(dirname "$conduit_flutter_root")"
                cp -R "${flutterSdk}" "$conduit_flutter_tmp"
                chmod -R u+w "$conduit_flutter_tmp"
                rm -rf "$conduit_flutter_root"
                mv "$conduit_flutter_tmp" "$conduit_flutter_root"
              fi

              export FLUTTER_ROOT="$conduit_flutter_root"
              export ANDROID_HOME="${androidSdkRoot}"
              export ANDROID_SDK_ROOT="$ANDROID_HOME"
              export ANDROID_NDK_HOME="${androidNdkRoot}"
              export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"
              export NDK="$ANDROID_NDK_HOME"
              export PATH="$ANDROID_HOME/platform-tools:$ANDROID_HOME/cmdline-tools/21.0/bin:${androidSdk}/bin:$PATH"
              export GRADLE_OPTS="''${GRADLE_OPTS:-} -Dandroid.aapt2FromMavenOverride=$ANDROID_HOME/build-tools/${androidBuildToolsVersion}/aapt2"
              export PUB_CACHE="$HOME/.cache/conduit/pub"
              export GRADLE_USER_HOME="$HOME/.cache/conduit/gradle"
              export ANDROID_USER_HOME="$HOME/.cache/conduit/android"
              export ANDROID_AVD_HOME="$ANDROID_USER_HOME/avd"
              conduit_flutter_home="$HOME/.cache/conduit/home"
              conduit_flutter_config_home="$conduit_flutter_home/.config"
              export FLUTTER_SUPPRESS_ANALYTICS="''${FLUTTER_SUPPRESS_ANALYTICS:-true}"
              export GIT_CONFIG_COUNT="1"
              export GIT_CONFIG_KEY_0="safe.directory"
              export GIT_CONFIG_VALUE_0="$FLUTTER_ROOT"

              mkdir -p "$PUB_CACHE" "$GRADLE_USER_HOME" "$ANDROID_USER_HOME" "$ANDROID_AVD_HOME" "$conduit_flutter_config_home/flutter"
              printf '{\n  "jdk-dir": "%s"\n}\n' "$JAVA_HOME" > "$conduit_flutter_config_home/flutter/settings"
              if [ ! -x "$FLUTTER_ROOT/bin/flutter.real" ]; then
                mv "$FLUTTER_ROOT/bin/flutter" "$FLUTTER_ROOT/bin/flutter.real"
              fi
              cat > "$FLUTTER_ROOT/bin/flutter" <<EOF
#!${pkgs.runtimeShell}
export HOME="$conduit_flutter_home"
export XDG_CONFIG_HOME="$conduit_flutter_config_home"
export JAVA_HOME="$JAVA_HOME"
export PUB_CACHE="$PUB_CACHE"
export GRADLE_USER_HOME="$GRADLE_USER_HOME"
export ANDROID_USER_HOME="$ANDROID_USER_HOME"
export ANDROID_AVD_HOME="$ANDROID_AVD_HOME"
exec "$FLUTTER_ROOT/bin/flutter.real" "\$@"
EOF
              chmod +x "$FLUTTER_ROOT/bin/flutter"
              export PATH="$FLUTTER_ROOT/bin:$FLUTTER_ROOT/bin/cache/dart-sdk/bin:$PATH"

              if [ ! -e android/local.properties ]; then
                printf 'flutter.sdk=%s\n' "$FLUTTER_ROOT" > android/local.properties
              fi
            '';
          };
        });
    };
}
