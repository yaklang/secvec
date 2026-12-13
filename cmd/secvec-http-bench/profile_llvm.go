//go:build secvec_clang_profile && minirehs_regions && cgo

package main

// This training-only build also needs -fprofile-instr-generate in both
// CGO_CFLAGS and CGO_LDFLAGS. See tools/secvec-bench/train_pgo.py.

// extern int __llvm_profile_write_file(void);
import "C"

import "errors"

func init() {
	flushNativeProfile = func() error {
		if C.__llvm_profile_write_file() != 0 {
			return errors.New("failed to write LLVM profile")
		}
		return nil
	}
}
