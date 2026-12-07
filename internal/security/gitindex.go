package security

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path"
	"strings"
)

var errGitIndex = errors.New("unsupported or malformed Git index")

// SensitiveTrackedPaths checks the index of a standard checkout without invoking
// Git, reading Git config, or resolving paths from the repository.
func SensitiveTrackedPaths(ctx context.Context, root *os.Root) (int, error) {
	git, err := root.Lstat(".git")
	if err != nil {
		return 0, err
	}
	if !git.IsDir() {
		return 0, errGitIndex
	}
	const maxIndex = 2 * 1024 * 1024
	file, err := open(root, ".git/index", maxIndex)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	contents, err := io.ReadAll(io.LimitReader(file, maxIndex+1))
	if err != nil || len(contents) > maxIndex {
		return 0, errGitIndex
	}
	return countSensitive(ctx, contents)
}

func countSensitive(ctx context.Context, data []byte) (int, error) {
	width := indexHashWidth(data)
	if width == 0 || len(data) < 12+width || string(data[:4]) != "DIRC" {
		return 0, errGitIndex
	}
	version := binary.BigEndian.Uint32(data[4:8])
	count := binary.BigEndian.Uint32(data[8:12])
	if version < 2 || version > 4 || count > 32768 {
		return 0, errGitIndex
	}
	entries := data[12 : len(data)-width]
	var previous string
	matched := map[string]struct{}{}
	for range count {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		fixed := 42 + width
		if len(entries) < fixed {
			return 0, errGitIndex
		}
		flags := binary.BigEndian.Uint16(entries[fixed-2 : fixed])
		var extended uint16
		if flags&0x4000 != 0 {
			if version == 2 || len(entries) < fixed+2 {
				return 0, errGitIndex
			}
			extended = binary.BigEndian.Uint16(entries[fixed : fixed+2])
			fixed += 2
		}
		prefix := ""
		if version == 4 {
			remove, n := indexVarint(entries[fixed:])
			if n == 0 || remove > len(previous) {
				return 0, errGitIndex
			}
			prefix = previous[:len(previous)-remove]
			fixed += n
		}
		ending := bytes.IndexByte(entries[fixed:], 0)
		if ending < 0 || len(prefix)+ending > 4096 {
			return 0, errGitIndex
		}
		name := prefix + string(entries[fixed:fixed+ending])
		if name == "" || strings.HasSuffix(name, "/") {
			return 0, errGitIndex
		}
		previous = name
		consumed := fixed + ending + 1
		if version != 4 {
			consumed = (consumed + 7) &^ 7
		}
		if consumed > len(entries) {
			return 0, errGitIndex
		}
		entries = entries[consumed:]
		if extended&0x2000 == 0 && sensitiveFilename(name) {
			matched[name] = struct{}{}
		}
	}
	for len(entries) > 0 {
		if len(entries) < 8 || entries[0] < 'A' || entries[0] > 'Z' {
			return 0, errGitIndex
		}
		size := binary.BigEndian.Uint32(entries[4:8])
		if uint64(size) > uint64(len(entries)-8) {
			return 0, errGitIndex
		}
		entries = entries[8+int(size):]
	}
	return len(matched), nil
}

func indexHashWidth(data []byte) int {
	if len(data) >= sha1.Size {
		body := data[:len(data)-sha1.Size]
		sum := sha1.Sum(body)
		if bytes.Equal(sum[:], data[len(body):]) {
			return sha1.Size
		}
	}
	if len(data) >= sha256.Size {
		body := data[:len(data)-sha256.Size]
		sum := sha256.Sum256(body)
		if bytes.Equal(sum[:], data[len(body):]) {
			return sha256.Size
		}
	}
	return 0
}

func indexVarint(data []byte) (int, int) {
	value := 0
	for index, b := range data[:min(len(data), 3)] {
		value = (value << 7) | int(b&0x7f)
		if b&0x80 == 0 {
			return value, index + 1
		}
		value++
	}
	return 0, 0
}

func sensitiveFilename(name string) bool {
	name = strings.ToLower(path.Base(name))
	if name == ".env.example" || name == ".env.sample" || name == ".env.template" {
		return false
	}
	if name == ".env" || strings.HasPrefix(name, ".env.") || name == "id_rsa" || name == "id_ed25519" {
		return true
	}
	switch path.Ext(name) {
	case ".pem", ".key", ".pfx", ".p12":
		return true
	}
	return false
}
