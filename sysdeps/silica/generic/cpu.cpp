#include <silica/cpu.h>
#include <silica/sysdeps_abi.h>

extern "C" void __silica_cpu_features(uint64_t out[4]) {
	__silica_sys_cpu_features(out);
}
