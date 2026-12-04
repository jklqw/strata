//go:build !linux

package home

import "io"

type openedReadFile struct {
	File interface {
		io.ReaderAt
		Close() error
	}
	Meta      FileMeta
	Offset    int64
	Length    int64
	TotalSize int64
	HasRange  bool
}

func modifiedDuringRead(_ *openedReadFile, _ int64) bool {
	return false
}

func openReadFileLinux(_, _ string, _ []string, _, _, _ string, _ int64) (*openedReadFile, bool, error) {
	return nil, false, ErrUnsupportedOS
}

func writeFileLinux(_, _ string, _ []string, _ string, _, _ int, _ io.Reader, _ PutOptions, _ int64) (FileMeta, error) {
	return FileMeta{}, ErrUnsupportedOS
}

func deletePathLinux(_, _ string, _ []string, _ string, _ bool, _, _ int) (DeleteResult, error) {
	return DeleteResult{}, ErrUnsupportedOS
}

func movePathLinux(_, _ string, _ []string, _ string, _ []string, _ string, _, _ int, _ MoveRequest) (MoveResponse, error) {
	return MoveResponse{}, ErrUnsupportedOS
}

func listTreeLinux(_, _ string, _ []string, _ string, _ []string, _, _ int, _ bool) (TreeResponse, error) {
	return TreeResponse{}, ErrUnsupportedOS
}

func cleanupTempFilesLinux(_, _ string, _ int) (int, error) {
	return 0, ErrUnsupportedOS
}
