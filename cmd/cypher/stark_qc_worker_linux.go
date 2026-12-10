//go:build starkqc && cgo

package main

/*
#cgo LDFLAGS: ${SRCDIR}/../../build/stark-qc/target/release/libcypher_stark_qc_worker.a -lgcc_s -lutil -lrt -lpthread -lm -ldl -lc
int cypher_stark_qc_run(unsigned char operation);
*/
import "C"

import (
	"fmt"
	"os"

	"github.com/cypherium/cypher/reconfig/hotstuff"
)

func init() {
	hotstuff.UseEmbeddedSTARKQCWorker()
	runEmbeddedSTARKQCWorker = starkQCWorkerMain
}

func starkQCWorkerMain(args []string) int {
	if len(args) == 1 {
		switch args[0] {
		case "profile":
			return int(C.cypher_stark_qc_run(0))
		case "prove":
			return int(C.cypher_stark_qc_run(1))
		case "verify":
			return int(C.cypher_stark_qc_run(2))
		}
	}
	fmt.Fprintln(os.Stderr, "expected STARK QC operation: profile, prove, or verify")
	return 2
}
