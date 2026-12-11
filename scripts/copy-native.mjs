import { copyFileSync, existsSync } from 'node:fs';
import { resolve } from 'node:path';

const targetDir = resolve(process.cwd(), 'native/target/release');
const outDir = resolve(process.cwd(), 'native');

function platformArtifact() {
  const { platform, arch } = process;
  if (platform === 'linux') {
    return {
      src: resolve(targetDir, 'librpp_native.so'),
      dst: resolve(outDir, `rpp_native.linux-${arch}-gnu.node`),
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
