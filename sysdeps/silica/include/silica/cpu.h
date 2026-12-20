#ifndef _SILICA_CPU_H
#define _SILICA_CPU_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Read the kernel-sanitized, lowest-common-denominator CPU ISA feature block
 * across all online processors directly from ProcessInfo (zero syscalls).
 *
 * AArch64 layout:
 *   out[0] = sanitized ID_AA64ISAR0_EL1
 *   out[1] = sanitized ID_AA64ISAR1_EL1
 *   out[2] = sanitized ID_AA64PFR0_EL1
 *   out[3] = sanitized ID_AA64PFR1_EL1
 *
 * amd64 layout (OS-gated by XCR0 / CR4):
 *   out[0] = (CPUID 1:ECX) | ((uint64_t)CPUID 1:EDX << 32)
 *   out[1] = (CPUID 7.0:EBX) | ((uint64_t)CPUID 7.0:ECX << 32)
 *   out[2] = (CPUID 7.0:EDX) | ((uint64_t)CPUID 7.1:EAX << 32)
 *   out[3] = (CPUID 0x80000001:ECX) | ((uint64_t)CPUID 0x80000001:EDX << 32)
 */
void __silica_cpu_features(uint64_t out[4]);

#if defined(__aarch64__)

static inline uint32_t _silica_arm_nibble(uint64_t reg, unsigned shift) {
	return (uint32_t)((reg >> shift) & 0xFU);
}

static inline bool silica_aarch64_has_aes(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return _silica_arm_nibble(f[0], 4) >= 1U;
}

static inline bool silica_aarch64_has_pmull(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return _silica_arm_nibble(f[0], 4) >= 2U;
}

static inline bool silica_aarch64_has_sha1(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return _silica_arm_nibble(f[0], 8) >= 1U;
}

static inline bool silica_aarch64_has_sha256(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return _silica_arm_nibble(f[0], 12) >= 1U;
}

static inline bool silica_aarch64_has_sha512(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return _silica_arm_nibble(f[0], 12) >= 2U;
}

static inline bool silica_aarch64_has_crc32(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return _silica_arm_nibble(f[0], 16) >= 1U;
}

static inline bool silica_aarch64_has_lse(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return _silica_arm_nibble(f[0], 20) >= 2U;
}

static inline bool silica_aarch64_has_sha3(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return _silica_arm_nibble(f[0], 32) >= 1U;
}

static inline bool silica_aarch64_has_dotprod(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return _silica_arm_nibble(f[0], 44) >= 1U;
}

static inline bool silica_aarch64_has_rng(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return _silica_arm_nibble(f[0], 60) >= 1U;
}

static inline bool silica_aarch64_has_pauth(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return (_silica_arm_nibble(f[1], 4) >= 1U) || (_silica_arm_nibble(f[1], 8) >= 1U);
}

static inline bool silica_aarch64_has_bf16(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return _silica_arm_nibble(f[1], 44) >= 1U;
}

static inline bool silica_aarch64_has_i8mm(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return _silica_arm_nibble(f[1], 52) >= 1U;
}

static inline bool silica_aarch64_has_fp16(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	uint32_t fp = _silica_arm_nibble(f[2], 16);
	return fp != 0xFU && fp >= 1U;
}

static inline bool silica_aarch64_has_sve(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return _silica_arm_nibble(f[2], 32) >= 1U;
}

static inline bool silica_aarch64_has_bti(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return _silica_arm_nibble(f[3], 0) >= 1U;
}

#elif defined(__amd64__)

static inline bool silica_amd64_has_aesni(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return (f[0] & (1ULL << 25)) != 0;
}

static inline bool silica_amd64_has_pclmulqdq(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return (f[0] & (1ULL << 1)) != 0;
}

static inline bool silica_amd64_has_avx2(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return (f[1] & (1ULL << 5)) != 0;
}

static inline bool silica_amd64_has_shani(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return (f[1] & (1ULL << 29)) != 0;
}

static inline bool silica_amd64_has_avx512f(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return (f[1] & (1ULL << 16)) != 0;
}

static inline bool silica_amd64_has_pku(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return (f[1] & (1ULL << (32 + 4))) != 0;
}

static inline bool silica_amd64_has_cet_ss(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return (f[1] & (1ULL << (32 + 7))) != 0;
}

static inline bool silica_amd64_has_cet_ibt(void) {
	uint64_t f[4];
	__silica_cpu_features(f);
	return (f[2] & (1ULL << 20)) != 0;
}

#endif

#ifdef __cplusplus
}
#endif

#endif /* _SILICA_CPU_H */
