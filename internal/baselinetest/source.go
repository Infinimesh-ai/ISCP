// Package baselinetest gives tests the source tree of an earlier commit of
// this repository, so that they can build and run an executable as it was
// before a change whose effect on old executables they verify.
package baselinetest

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

// Revision is the commit that imported the SparkClaw baseline
// (docs/sparkclaw-baseline.md): the Relay and the issuers as they were before
// the writer fences. The full object name is content-addressed, so an
// executable built from it runs the historical implementation on any platform.
const Revision = "10fe37b3bd02a56b4f9d6cb8dc0333d7eec5356a"

// Extract writes the tree of Revision, read from the Git repository that
// contains the directory repo, into target, which it creates. The commit has
// to be present in that repository: a shallow clone that does not reach it
// fails here.
func Extract(repo, target string) error {
	if err := os.Mkdir(target, 0o750); err != nil {
		return err
	}
	root, err := os.OpenRoot(target)
	if err != nil {
		return err
	}
	defer root.Close()
	var stderr bytes.Buffer
	export := exec.Command("git", "archive", "--format=tar", Revision)
	export.Dir = repo
	export.Stderr = &stderr
	stream, err := export.StdoutPipe()
	if err != nil {
		return err
	}
	if err = export.Start(); err != nil {
		return err
	}
	unpackErr := unpack(tar.NewReader(stream), root)
	if unpackErr != nil {
		// Let git finish instead of blocking on a pipe nobody reads.
		_, _ = io.Copy(io.Discard, stream)
	}
	if err = export.Wait(); err != nil {
		return fmt.Errorf("git archive %s: %w: %s", Revision, err, bytes.TrimSpace(stderr.Bytes()))
	}
	return unpackErr
}

func unpack(reader *tar.Reader, root *os.Root) error {
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if header.Typeflag != tar.TypeDir && header.Typeflag != tar.TypeReg {
			continue // the pax global header; the baseline tree has no links
		}
		// root confines every path to the target directory.
		name := filepath.FromSlash(header.Name)
		if header.Typeflag == tar.TypeDir {
			if err = root.MkdirAll(name, 0o750); err != nil {
				return err
			}
			continue
		}
		if err = root.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			return err
		}
		out, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, reader)
		if closeErr := out.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
	}
}
