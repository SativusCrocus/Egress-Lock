package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	fnv1aOffsetBasis uint32 = 2166136261
	fnv1aPrime       uint32 = 16777619
)

// ProcessIdentity captures the tamper-resistant kernel/userspace identity of an executable.
type ProcessIdentity struct {
	BinaryID     uint32 `json:"binary_id"`
	Path         string `json:"path"`
	RealPath     string `json:"real_path,omitempty"`
	Script       string `json:"script,omitempty"`
	SHA256       string `json:"sha256"`
	ScriptSHA256 string `json:"script_sha256,omitempty"`
	Dev          uint64 `json:"dev,omitempty"`
	Inode        uint64 `json:"inode,omitempty"`
	CtimeNS      uint64 `json:"ctime_ns,omitempty"`
}

// IsInterpreter reports whether the executable basename is an interpreter whose
// argv[1] script path must be bound into binary_id to prevent script spoofing.
func IsInterpreter(execPath string) bool {
	base := filepath.Base(execPath)
	if strings.HasPrefix(base, "python") {
		return true
	}
	switch base {
	case "node", "nodejs", "java", "sh", "bash", "dash":
		return true
	default:
		return false
	}
}

// ComputeBinaryID matches the exact FNV-1a 32-bit algorithm used in bpf/egress_lock.c:
// hash(dev, inode, ctime_ns [, canonical_script_prefix_64]) with 0 mapped to 1.
func ComputeBinaryID(dev, inode, ctimeNS uint64, canonicalScript string) uint32 {
	h := fnv1aOffsetBasis
	h = fnv1aU64(h, dev)
	h = fnv1aU64(h, inode)
	h = fnv1aU64(h, ctimeNS)
	if canonicalScript != "" {
		limit := len(canonicalScript)
		if limit > 63 {
			limit = 63
		}
		for i := 0; i < limit; i++ {
			b := canonicalScript[i]
			if b == 0 {
				break
			}
			h ^= uint32(b)
			h *= fnv1aPrime
		}
	}
	if h == 0 {
		return 1
	}
	return h
}

func fnv1aU64(hash uint32, val uint64) uint32 {
	for i := 0; i < 8; i++ {
		b := uint8((val >> (i * 8)) & 0xff)
		hash ^= uint32(b)
		hash *= fnv1aPrime
	}
	return hash
}

// HashFile computes the lowercase hex SHA-256 digest of a file on disk.
func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Inspect resolves symlinks, reads (dev, inode, ctime) and SHA-256 for the binary
// and (for interpreters) its canonical argv[1] script.
func Inspect(execPath, scriptArg string) (*ProcessIdentity, error) {
	if execPath == "" {
		return nil, fmt.Errorf("executable path is empty")
	}
	resolvedBin, err := filepath.EvalSymlinks(execPath)
	if err != nil {
		return nil, fmt.Errorf("resolve executable %q: %w", execPath, err)
	}
	absBin, err := filepath.Abs(resolvedBin)
	if err != nil {
		return nil, err
	}

	fi, err := os.Stat(absBin)
	if err != nil {
		return nil, fmt.Errorf("stat executable %q: %w", absBin, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("stat_t unavailable for %q", absBin)
	}

	binHash, err := HashFile(absBin)
	if err != nil {
		return nil, fmt.Errorf("hash executable %q: %w", absBin, err)
	}

	dev := uint64(st.Dev)
	inode := uint64(st.Ino)
	ctimeNS := uint64(st.Ctim.Sec)*1_000_000_000 + uint64(st.Ctim.Nsec)

	var canonicalScript, scriptHash string
	if IsInterpreter(absBin) && scriptArg != "" {
		resolvedScript, err := filepath.EvalSymlinks(scriptArg)
		if err != nil {
			return nil, fmt.Errorf("resolve interpreter script %q: %w", scriptArg, err)
		}
		absScript, err := filepath.Abs(resolvedScript)
		if err != nil {
			return nil, err
		}
		canonicalScript = absScript
		scriptHash, err = HashFile(absScript)
		if err != nil {
			return nil, fmt.Errorf("hash interpreter script %q: %w", absScript, err)
		}
	}

	return &ProcessIdentity{
		BinaryID:     ComputeBinaryID(dev, inode, ctimeNS, canonicalScript),
		Path:         execPath,
		RealPath:     absBin,
		Script:       canonicalScript,
		SHA256:       binHash,
		ScriptSHA256: scriptHash,
		Dev:          dev,
		Inode:        inode,
		CtimeNS:      ctimeNS,
	}, nil
}

// Verify checks that an observed runtime executable matches an expected allowlisted
// binary entry (preventing symlink/rename/script-swap spoofing).
func Verify(expectedSHA256, expectedScript, expectedScriptSHA256 string, candidate *ProcessIdentity) error {
	if candidate == nil {
		return fmt.Errorf("nil candidate process identity")
	}
	if expectedSHA256 != "" && !strings.EqualFold(expectedSHA256, candidate.SHA256) {
		return fmt.Errorf("binary sha256 mismatch: expected %s, got %s (possible renamed/replaced binary spoof)", expectedSHA256, candidate.SHA256)
	}
	if expectedScript != "" {
		if candidate.Script != expectedScript {
			return fmt.Errorf("interpreter script path mismatch: expected %q, got %q", expectedScript, candidate.Script)
		}
		if expectedScriptSHA256 != "" && !strings.EqualFold(expectedScriptSHA256, candidate.ScriptSHA256) {
			return fmt.Errorf("interpreter script sha256 mismatch: expected %s, got %s", expectedScriptSHA256, candidate.ScriptSHA256)
		}
	}
	return nil
}
