//go:build !unix

package blob

import "errors"

func freeBytes(string) (int64, error) {
	return 0, errors.New("free-space check unsupported on this platform")
}
