import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzeRustSecuritySource,
  validateCppSandboxSource,
} from './systemsSandbox';

test('validateCppSandboxSource allows standard memory-safe C++20 headers and blocks system/file APIs', () => {
  const safe = `
    #include <iostream>
    #include <vector>
    #include <cstdint>
    int main() {
      std::vector<uint8_t> buf{0x5a, 0x10};
      std::cout << buf.size() << std::endl;
      return 0;
    }
  `;
  assert.equal(validateCppSandboxSource(safe).allowed, true);

  const dangerousSystem = `
    #include <cstdlib>
    int main() { system("id"); return 0; }
  `;
  assert.equal(validateCppSandboxSource(dangerousSystem).allowed, false);

  const dangerousFs = `
    #include <fstream>
    int main() { return 0; }
  `;
  assert.equal(validateCppSandboxSource(dangerousFs).allowed, false);
});

test('analyzeRustSecuritySource catches unsafe blocks and validates bounds-checked Rust code', () => {
  const unsafeRust = `
    fn main() {
      let buf = [1u8, 2, 3];
      unsafe {
        let p = buf.as_ptr();
        let _x = std::mem::transmute::<*const u8, usize>(p);
      }
      println!("ran");
    }
  `;
  const unsafeRes = analyzeRustSecuritySource(unsafeRust);
  assert.equal(unsafeRes.compiledClean, false);
  assert.ok(unsafeRes.findings.some((f) => f.rule === 'RUST-UNSAFE-01'));
  assert.ok(unsafeRes.findings.some((f) => f.rule === 'RUST-UB-02'));

  const safeRust = `
    fn main() {
      let packet: [u8; 4] = [0x45, 0x00, 0x00, 0x28];
      if let Some(len) = packet.get(3).and_then(|b| b.checked_add(16)) {
        println!("Safe length: {}", len);
      }
    }
  `;
  const safeRes = analyzeRustSecuritySource(safeRust);
  assert.equal(safeRes.compiledClean, true);
  assert.equal(safeRes.safetyScore, 100);
  assert.ok(safeRes.simulatedOutput.includes('Safe length:'));
});
