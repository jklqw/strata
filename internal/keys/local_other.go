//go:build !unix

package keys

import "fmt"

func readStrictMasterKeyFile(_ string) ([]byte, error) {
	return nil, fmt.Errorf("%w: local master key provider is supported only on unix hosts", ErrInvalidKeyFile)
}
