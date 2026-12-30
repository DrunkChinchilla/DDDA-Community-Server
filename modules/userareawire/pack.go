// Package userareawire packs the unchanged 5308-byte UserArea into its original
// 2048-byte envelope. It has no dependency on storage, identity or game handlers.
package userareawire

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/blowfish"
)

var ErrCapacity = errors.New("user area exceeds original wire capacity")

func Pack(raw []byte) ([]byte, error) {
	if len(raw) != 5308 {
		return nil, errors.New("invalid physical UserArea length")
	}
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	z := buf.Bytes()
	compressed := make([]byte, 32+len(z))
	binary.LittleEndian.PutUint32(compressed[:4], 0x12122700)
	binary.LittleEndian.PutUint32(compressed[4:8], uint32(len(z)))
	binary.LittleEndian.PutUint32(compressed[8:12], uint32(len(raw)))
	sum := sha1.Sum(z)
	copy(compressed[12:32], sum[:])
	swap(compressed[12:32])
	copy(compressed[32:], z)
	cipher, err := blowfish.NewCipher([]byte("nokupak amugod uznogarod"))
	if err != nil {
		return nil, err
	}
	n := (len(compressed) + 7) / 8 * 8
	if n+8 > 2048 {
		return nil, ErrCapacity
	}
	output := make([]byte, 2048)
	binary.LittleEndian.PutUint32(output[:4], 0x12122700)
	binary.LittleEndian.PutUint32(output[4:8], uint32(len(compressed)))
	copy(output[8:], compressed)
	for i := 8; i < 8+n; i += 8 {
		swap(output[i : i+8])
		cipher.Encrypt(output[i:i+8], output[i:i+8])
		swap(output[i : i+8])
	}
	for i := 8 + n; i < len(output); i++ {
		output[i] = 0xDD
	}
	return output, nil
}
func swap(b []byte) {
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
}
