// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func sparseHeaderBytes(bandSectors, diskSectors uint32, ids ...uint32) []byte {
	head := make([]byte, sparseHeader+int64(len(ids))*int64(bandSectors)*512)
	copy(head, "sprs")
	binary.BigEndian.PutUint32(head[4:], 3)
	binary.BigEndian.PutUint32(head[8:], bandSectors)
	binary.BigEndian.PutUint32(head[16:], diskSectors)
	for i, id := range ids {
		binary.BigEndian.PutUint32(head[64+4*i:], id)
	}
	return head
}

func TestSparseImageRejectsDuplicateBand(t *testing.T) {
	data := sparseHeaderBytes(1, 2, 1, 1)
	if _, err := openSparseImage(bytes.NewReader(data), int64(len(data))); err == nil || !strings.Contains(err.Error(), "repeats band") {
		t.Fatalf("duplicate band table accepted: %v", err)
	}
	data = sparseHeaderBytes(1, 2, 1, 2)
	if s, err := openSparseImage(bytes.NewReader(data), int64(len(data))); err != nil || s.Size() != 1024 {
		t.Fatalf("valid sparse image rejected: %v", err)
	}
}
