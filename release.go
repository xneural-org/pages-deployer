package main

import (
	"archive/tar"
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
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

const (
	// Longer names cannot be served anyway. The cap also bounds how deep one entry can nest.
	maxEntryNameLength = 4096
	maxNameComponent   = 255
)

// errBadArchive marks errors caused by the uploaded archive rather than by the server.
var errBadArchive = errors.New("bad archive")

type limits struct {
	maxExtractedBytes int64
	// maxFiles bounds the files and directories of a site, and with them the inodes it takes.
	maxFiles int
}

func newReleaseID(now time.Time) (string, error) {
	random := make([]byte, 4)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	return now.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(random), nil
}

type extractor struct {
	root      *os.Root
	lim       limits
	entries   int
	files     int
	extracted int64
	// lastDir is the directory created or checked most recently. Archives list the files of a
	// directory together, so remembering it saves most of the directory lookups.
	lastDir string
	// rootSeen is set once the archive's root entry was handled.
	rootSeen bool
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

	x := &extractor{root: root, lim: lim}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: %w", errBadArchive, err)
		}
		if err := x.extract(hdr, tr); err != nil {
			return err
		}
	}

	if x.files == 0 {
		return fmt.Errorf("%w: archive contains no files", errBadArchive)
	}
	return nil
}

// extract handles one archive entry. Every entry counts against the limit, and so does every
// directory it creates: a small archive must neither take unbounded inodes nor keep the deployer
// busy with entries that create nothing.
func (x *extractor) extract(hdr *tar.Header, body io.Reader) error {
	name, err := cleanEntryName(hdr.Name)
	if err != nil {
		return err
	}

	switch hdr.Typeflag {
	case tar.TypeXGlobalHeader:
		return x.count()
	case tar.TypeDir:
		// GNU tar lists the root as "./". It creates nothing, so the first one is free and a site
		// can use all of -max-files. Repeats count like other entries that create nothing.
		if name == "" && !x.rootSeen {
			x.rootSeen = true
			return nil
		}
		created, err := x.makeDirs(name)
		if err != nil || created > 0 {
			return err
		}
		return x.count()
	case tar.TypeReg:
		if name == "" {
			return fmt.Errorf("%w: file entry without a name", errBadArchive)
		}
		if _, err := x.makeDirs(path.Dir(name)); err != nil {
			return err
		}
		if err := x.count(); err != nil {
			return err
		}
		x.files++
		written, err := writeFile(x.root, name, body, x.lim.maxExtractedBytes-x.extracted)
		x.extracted += written
		return err
	default:
		return fmt.Errorf("%w: %q is not a regular file or directory", errBadArchive, hdr.Name)
	}
}

func (x *extractor) count() error {
	x.entries++
	if x.entries > x.lim.maxFiles {
		return fmt.Errorf("%w: more than %d files and directories", errBadArchive, x.lim.maxFiles)
	}
	return nil
}

// makeDirs creates the slash-separated directory dir and its missing parents, and returns how
// many directories it created. Each of them counts against the limit.
func (x *extractor) makeDirs(dir string) (int, error) {
	if dir == "" || dir == "." {
		return 0, nil
	}
	known := x.lastDir + "/"
	created := 0
	for i := 1; i <= len(dir); i++ {
		if i < len(dir) && dir[i] != '/' {
			continue
		}
		parent := dir[:i]
		if strings.HasPrefix(known, parent+"/") {
			continue
		}
		err := x.root.Mkdir(filepath.FromSlash(parent), 0o750)
		switch {
		case err == nil:
			created++
			if err := x.count(); err != nil {
				return created, err
			}
		case errors.Is(err, fs.ErrExist):
			info, err := x.root.Lstat(filepath.FromSlash(parent))
			if err != nil {
				return created, err
			}
			if !info.IsDir() {
				return created, fmt.Errorf("%w: %q is both a file and a directory", errBadArchive, parent)
			}
		case errors.Is(err, syscall.ENOTDIR):
			return created, fmt.Errorf("%w: %q is below a file", errBadArchive, parent)
		default:
			return created, err
		}
	}
	x.lastDir = dir
	return created, nil
}

// cleanEntryName returns the slash-separated path of an archive entry relative to the archive
// root ("" for the root itself), and rejects entries that would land outside of it.
func cleanEntryName(name string) (string, error) {
	if len(name) > maxEntryNameLength {
		return "", fmt.Errorf("%w: entry name of %d bytes is too long", errBadArchive, len(name))
	}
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
	for component := range strings.SplitSeq(clean, "/") {
		if len(component) > maxNameComponent {
			return "", fmt.Errorf("%w: entry %q has a name longer than %d bytes", errBadArchive, name, maxNameComponent)
		}
	}
	return clean, nil
}

// sourceReader remembers whether reading the archive failed, which tells a bad upload apart from
// a failure to write the file.
type sourceReader struct {
	r   io.Reader
	err error
}

func (s *sourceReader) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		s.err = err
	}
	return n, err
}

// writeFile writes the slash-separated file name below root, and fails once it holds more than
// remaining bytes.
func writeFile(root *os.Root, name string, r io.Reader, remaining int64) (int64, error) {
	f, err := root.OpenFile(filepath.FromSlash(name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if errors.Is(err, syscall.EISDIR) || errors.Is(err, syscall.ENOTDIR) {
		return 0, fmt.Errorf("%w: %q is both a file and a directory", errBadArchive, name)
	}
	if err != nil {
		return 0, err
	}
	src := &sourceReader{r: io.LimitReader(r, remaining+1)}
	written, err := io.Copy(f, src)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	switch {
	case src.err != nil:
		return written, fmt.Errorf("%w: %w", errBadArchive, src.err)
	case err != nil:
		return written, err
	case written > remaining:
		return written, fmt.Errorf("%w: extracted size exceeds the limit", errBadArchive)
	}
	return written, nil
}

// activateRelease points <root>/<owner>/<repo> at the release. The caller must hold the
// repository's lock.
func activateRelease(root, owner, repo, id string) error {
	ownerDir := filepath.Join(root, owner)
	if err := os.MkdirAll(ownerDir, 0o750); err != nil {
		return err
	}
	link := filepath.Join(ownerDir, repo)
	// rename(2) cannot replace a directory with a symlink, and what is there was not published by
	// the deployer.
	if info, err := os.Lstat(link); err == nil && info.Mode()&fs.ModeSymlink == 0 {
		return fmt.Errorf("%s exists and is not a symlink, remove it to publish this repository", link)
	}

	// The temporary link lives next to the releases rather than in the owner's directory, where
	// its name could be the name of another repository. Its target is relative to the place it
	// is renamed to.
	tmpLink := filepath.Join(root, releasesDir, owner, repo, id+".link")
	target := filepath.ToSlash(filepath.Join("..", releasesDir, owner, repo, id))
	if err := os.Symlink(target, tmpLink); err != nil {
		return err
	}
	if err := os.Rename(tmpLink, link); err != nil {
		_ = os.Remove(tmpLink)
		return err
	}
	return nil
}

// pruneReleases removes every release of the repository but the given one, including leftovers of
// failed deploys. The caller must hold the repository's lock.
func pruneReleases(root, owner, repo, keep string) error {
	repoReleases := filepath.Join(root, releasesDir, owner, repo)
	entries, err := os.ReadDir(repoReleases)
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		if entry.Name() != keep {
			if err := os.RemoveAll(filepath.Join(repoReleases, entry.Name())); err != nil {
				errs = append(errs, fmt.Errorf("remove old release %s: %w", entry.Name(), err))
			}
		}
	}
	return errors.Join(errs...)
}
