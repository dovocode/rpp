import { copyFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';

const buildTarget = process.env.RPP_TARGET || process.env.CARGO_BUILD_TARGET || '';
const targetDir = buildTarget
  ? resolve(process.cwd(), 'native/target', buildTarget, 'release')
  : resolve(process.cwd(), 'native/target/release');
const outDir = resolve(process.cwd(), 'native');

function detectLibc(arch) {
  const forced = process.env.RPP_LIBC?.toLowerCase();
  if (forced === 'musl' || forced === 'gnu') return forced;
  if (buildTarget.includes('musl')) return 'musl';
  if (buildTarget.includes('gnu')) return 'gnu';
  const muslLoader =
    arch === 'arm64' ? '/lib/ld-musl-aarch64.so.1' : '/lib/ld-musl-x86_64.so.1';
  if (existsSync('/etc/alpine-release') || existsSync(muslLoader)) {
    const hasGlibc =
      existsSync('/lib64/ld-linux-x86-64.so.2') ||
      existsSync('/lib/x86_64-linux-gnu/libc.so.6') ||
      existsSync('/lib/aarch64-linux-gnu/libc.so.6') ||
      existsSync('/lib/ld-linux-aarch64.so.1');
    if (!hasGlibc || existsSync('/etc/alpine-release')) return 'musl';
  }
  return 'gnu';
}

function platformArtifact() {
  if (buildTarget) {
    if (buildTarget === 'x86_64-unknown-linux-musl') {
      return {
        src: resolve(targetDir, 'librpp_native.so'),
        dst: resolve(outDir, 'rpp_native.linux-x64-musl.node'),
      };
    }
    if (buildTarget === 'aarch64-unknown-linux-musl') {
      return {
        src: resolve(targetDir, 'librpp_native.so'),
        dst: resolve(outDir, 'rpp_native.linux-arm64-musl.node'),
      };
    }
    if (buildTarget === 'x86_64-unknown-linux-gnu') {
      return {
        src: resolve(targetDir, 'librpp_native.so'),
        dst: resolve(outDir, 'rpp_native.linux-x64-gnu.node'),
      };
    }
    if (buildTarget === 'aarch64-unknown-linux-gnu') {
      return {
        src: resolve(targetDir, 'librpp_native.so'),
        dst: resolve(outDir, 'rpp_native.linux-arm64-gnu.node'),
      };
    }
  }

  const { platform, arch } = process;
  if (platform === 'linux') {
    const libc = detectLibc(arch);
    return {
      src: resolve(targetDir, 'librpp_native.so'),
      dst: resolve(outDir, `rpp_native.linux-${arch}-${libc}.node`),
    };
  }
  if (platform === 'darwin') {
    return {
      src: resolve(targetDir, 'librpp_native.dylib'),
      dst: resolve(outDir, `rpp_native.darwin-${arch}.node`),
    };
  }
  if (platform === 'win32') {
    return {
      src: resolve(targetDir, 'rpp_native.dll'),
      dst: resolve(outDir, `rpp_native.win32-${arch}-msvc.node`),
    };
  }
  throw new Error(`Unsupported platform: ${platform}-${arch}`);
}

const { src, dst } = platformArtifact();
if (!existsSync(src)) {
  throw new Error(`Native build output not found at ${src}`);
}
copyFileSync(src, dst);
console.log(`Copied ${src} -> ${dst}`);
