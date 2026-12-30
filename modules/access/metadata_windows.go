package access

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

func openPrivateJSON(path string) (*os.File, error) {
	var file *os.File
	err := retryMetadataIO(func() error {
		var err error
		file, err = os.Open(path)
		return err
	})
	return file, err
}

func replacePrivateJSON(source, path string) error {
	return retryMetadataIO(func() error { return os.Rename(source, path) })
}

// Standard Windows file handles can temporarily prevent replacement or
// reopening while another process reads or atomically replaces metadata.
func retryMetadataIO(operation func() error) error {
	for attempt := 0; ; attempt++ {
		err := operation()
		if attempt == 5 || !errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
}
