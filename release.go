package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// Layout below the content root:
//
//	<root>/<owner>/<repo>                      symlink to ../.releases/<owner>/<repo>/<id>
//	<root>/.releases/<owner>/<repo>/<id>/...   the extracted site
//
// Swapping the symlink with rename(2) makes a deploy atomic: a request sees either the old or the
// new release, never a partially written one. The link target is relative, so it resolves
// independently of where a container mounts the root. ".releases" is not a valid GitHub owner
// name, so it never collides with a published site. The web server in front must not serve it.
const releasesDir = ".releases"

// errBadArchive marks errors caused by the uploaded archive rather than by the server.
var errBadArchive = errors.New("bad archive")

type limits struct {
	maxExtractedBytes int64
	maxFiles          int
}

func newReleaseID(now time.Time) (string, error) {
	random := make([]byte, 4)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return now.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(random), nil
}

// extractArchive unpacks a gzipped tar into dest, which must not exist yet. Only regular files and
// directories are accepted: links could point outside dest, and device files and FIFOs are not
// part of a static site. All writes go through an os.Root, which confines them to dest even if
// cleanEntryName missed a path traversal.
func extractArchive(r io.Reader, dest string, lim limits) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("%w: not gzip: %w", errBadArchive, err)
	}
	defer func() { _ = gz.Close() }()

	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		return err
	}
	if err := os.Mkdir(dest, 0o750); err != nil {
		return err
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	tr := tar.NewReader(gz)
	var extracted int64
	files := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: %w", errBadArchive, err)
		}

		name, err := cleanEntryName(hdr.Name)
		if err != nil {
			return err
		}

		switch hdr.Typeflag {
		case tar.TypeXGlobalHeader:
			continue
		case tar.TypeDir:
			if name == "" {
				continue
			}
			if err := root.MkdirAll(filepath.FromSlash(name), 0o750); err != nil {
				return err
			}
		case tar.TypeReg:
			if name == "" {
				return fmt.Errorf("%w: file entry without a name", errBadArchive)
			}
			files++
			if files > lim.maxFiles {
				return fmt.Errorf("%w: more than %d files", errBadArchive, lim.maxFiles)
			}
			target := filepath.FromSlash(name)
			if err := root.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return err
			}
			written, err := writeFile(root, target, tr, lim.maxExtractedBytes-extracted)
			extracted += written
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: %q is not a regular file or directory", errBadArchive, hdr.Name)
		}
	}

	if files == 0 {
		return fmt.Errorf("%w: archive contains no files", errBadArchive)
	}
	return nil
}

// cleanEntryName returns the slash-separated path of an archive entry relative to the archive
// root ("" for the root itself), and rejects entries that would land outside of it.
func cleanEntryName(name string) (string, error) {
	if strings.Contains(name, "\\") || strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("%w: invalid entry name %q", errBadArchive, name)
	}
	if path.IsAbs(name) {
		return "", fmt.Errorf("%w: absolute entry name %q", errBadArchive, name)
	}
	clean := path.Clean(name)
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("%w: entry %q leaves the archive root", errBadArchive, name)
	}
	if clean == "." {
		return "", nil
	}
	return clean, nil
}

func writeFile(root *os.Root, target string, r io.Reader, remaining int64) (int64, error) {
	f, err := root.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return 0, err
	}
	written, err := io.Copy(f, io.LimitReader(r, remaining+1))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return written, fmt.Errorf("%w: %w", errBadArchive, err)
	}
	if written > remaining {
		return written, fmt.Errorf("%w: extracted size exceeds the limit", errBadArchive)
	}
	return written, nil
}

// activateRelease points <root>/<owner>/<repo> at the release and removes every other release of
// the repository. The caller must hold the repository's lock.
func activateRelease(root, owner, repo, id string) error {
	ownerDir := filepath.Join(root, owner)
	if err := os.MkdirAll(ownerDir, 0o750); err != nil {
		return err
	}
	repoReleases := filepath.Join(root, releasesDir, owner, repo)
	link := filepath.Join(ownerDir, repo)

	tmpLink := filepath.Join(ownerDir, "."+repo+".tmp-"+id)
	target := filepath.ToSlash(filepath.Join("..", releasesDir, owner, repo, id))
	if err := os.Symlink(target, tmpLink); err != nil {
		return err
	}
	if err := os.Rename(tmpLink, link); err != nil {
		_ = os.Remove(tmpLink)
		return err
	}

	// Remove old releases and leftovers of failed deploys.
	entries, err := os.ReadDir(repoReleases)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != id {
			if err := os.RemoveAll(filepath.Join(repoReleases, entry.Name())); err != nil {
				return fmt.Errorf("remove old release %s: %w", entry.Name(), err)
			}
		}
	}
	return nil
}
