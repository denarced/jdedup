package main

import (
	"bufio"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/alecthomas/kong"
)

type FileRecord struct {
	MD5      string `json:"md5"`
	Size     int64  `json:"size"`
	Modified int64  `json:"modtime_unix"`
}

type FileRecordPath struct {
	MD5      string
	Size     int64
	Modified int64
	Path     string
}

type DB struct {
	Files   map[string]FileRecord `json:"files"`
	Updated string                `json:"updated"`
}

type CLI struct {
	DB      string          `help:"Path to DB JSON file."                                 default:"db.json"`
	Calc    CalcCmd         `help:"Calculate checksums for JPG/JPEG files under paths."                     cmd:""`
	Renames RenamesCmd      `help:"Detect identical files (rename/duplicate candidates)."                   cmd:""`
	Replace RenameInFileCmd `help:"Replace filenames in a file."                                            cmd:""`
}

type CalcCmd struct {
	Paths []string `arg:"" name:"path" help:"Files or directories to scan."`
}

type RenamesCmd struct{}

type RenameInFileCmd struct {
	Path string `arg:"" name:"file" help:"Rename file references in this file." type:"existingfile"`
}

func main() {
	cli := CLI{}
	ctx := kong.Parse(&cli)
	err := ctx.Run(&cli)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func (c *CalcCmd) Run(globals *CLI) error {
	db, err := loadDB(globals.DB)
	if err != nil {
		return err
	}
	paths, err := listJPGs(c.Paths)
	if err != nil {
		return err
	}
	var toCompute []string
	for _, p := range paths {
		if rec, ok := db.Files[p]; !ok || rec.MD5 == "" {
			toCompute = append(toCompute, p)
		}
	}
	results := make(chan computeResult)
	var wg sync.WaitGroup
	for _, p := range toCompute {
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			sum, err := calculateJpgImageDataMD5(path)
			var size int64
			var mt int64
			if err == nil {
				if st, e := os.Stat(path); e == nil {
					size = st.Size()
					mt = st.ModTime().Unix()
				}
			}
			results <- computeResult{Path: path, MD5: sum, Err: err, Size: size, ModTime: mt}
		}(p)
	}
	go func() {
		wg.Wait()
		close(results)
	}()
	var okCount, errCount int
	for r := range results {
		if r.Err != nil {
			errCount++
			fmt.Fprintf(os.Stderr, "error: %s: %v\n", r.Path, r.Err)
			continue
		}
		db.Files[r.Path] = FileRecord{MD5: r.MD5, Size: r.Size, Modified: r.ModTime}
		okCount++
	}
	db.Updated = time.Now().Format(time.RFC3339)
	if err := saveDB(globals.DB, db); err != nil {
		return err
	}
	fmt.Printf("computed: %d, errors: %d, total in DB: %d\n", okCount, errCount, len(db.Files))
	return nil
}

func (*RenamesCmd) Run(globals *CLI) error {
	db, err := loadDB(globals.DB)
	if err != nil {
		return err
	}
	byHash := map[string][]string{}
	for p, rec := range db.Files {
		if rec.MD5 == "" {
			continue
		}
		byHash[rec.MD5] = append(byHash[rec.MD5], p)
	}
	type group struct {
		Hash  string
		Paths []string
	}
	var groups []group
	for h, ps := range byHash {
		if len(ps) > 1 {
			sort.Strings(ps)
			groups = append(groups, group{Hash: h, Paths: ps})
		}
	}
	sort.Slice(groups, func(i, j int) bool {
		if len(groups[i].Paths) == len(groups[j].Paths) {
			return groups[i].Hash < groups[j].Hash
		}
		return len(groups[i].Paths) > len(groups[j].Paths)
	})
	if len(groups) == 0 {
		fmt.Println("no rename/duplicate candidates found")
		return nil
	}
	for _, g := range groups {
		fmt.Printf("md5=%s\n", g.Hash)
		for _, p := range g.Paths {
			fmt.Printf("  %s\n", p)
		}
	}
	return nil
}

type computeResult struct {
	Path    string
	MD5     string
	Err     error
	Size    int64
	ModTime int64
}

func loadDB(path string) (*DB, error) {
	d := &DB{Files: map[string]FileRecord{}}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return d, nil
		}
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	if err := dec.Decode(d); err != nil {
		return nil, err
	}
	if d.Files == nil {
		d.Files = map[string]FileRecord{}
	}
	return d, nil
}

func saveDB(path string, db *DB) error {
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "    ")
	if err := enc.Encode(db); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func listJPGs(roots []string) ([]string, error) {
	var out []string
	seen := map[string]struct{}{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if !isJpg(d.Name()) {
				return nil
			}
			ap, err := filepath.Abs(path)
			if err != nil {
				return err
			}
			if _, ok := seen[ap]; ok {
				return nil
			}
			seen[ap] = struct{}{}
			out = append(out, ap)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

func calculateJpgImageDataMD5(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	br := bufio.NewReader(f)
	b1, err := br.ReadByte()
	if err != nil {
		return "", err
	}
	b2, err := br.ReadByte()
	if err != nil {
		return "", err
	}
	if b1 != 0xFF || b2 != 0xD8 {
		return "", errors.New("not a JPEG (missing SOI)")
	}
	h := md5.New()
	var pending *byte
	for {
		var code byte
		if pending != nil {
			code = *pending
			pending = nil
		} else {
			c, err := readMarkerCode(br)
			if err != nil {
				return "", err
			}
			code = c
		}
		switch {
		case code == 0xD9:
			sum := hex.EncodeToString(h.Sum(nil))
			return sum, nil
		case code == 0xD8 || code == 0x01:
		case code >= 0xD0 && code <= 0xD7:
		case code == 0xDA:
			l, err := readU16(br)
			if err != nil {
				return "", err
			}
			if _, err := io.CopyN(io.Discard, br, int64(l-2)); err != nil {
				return "", err
			}
			next, err := readEntropyToNextMarker(br, h)
			if err != nil {
				return "", err
			}
			pending = &next
		default:
			l, err := readU16(br)
			if err != nil {
				return "", err
			}
			if l < 2 {
				return "", errors.New("invalid segment length")
			}
			if _, err := io.CopyN(io.Discard, br, int64(l-2)); err != nil {
				return "", err
			}
		}
	}
}

func readMarkerCode(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if b != 0xFF {
			continue
		}
		for {
			nb, err := br.ReadByte()
			if err != nil {
				return 0, err
			}
			if nb == 0xFF {
				continue
			}
			if nb == 0x00 {
				continue
			}
			return nb, nil
		}
	}
}

func readU16(br *bufio.Reader) (int, error) {
	b1, err := br.ReadByte()
	if err != nil {
		return 0, err
	}
	b2, err := br.ReadByte()
	if err != nil {
		return 0, err
	}
	return int(b1)<<8 | int(b2), nil
}

func readEntropyToNextMarker(br *bufio.Reader, h io.Writer) (byte, error) {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if b != 0xFF {
			_, _ = h.Write([]byte{b})
			continue
		}
		nb, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if nb == 0x00 {
			_, _ = h.Write([]byte{0xFF, 0x00})
			continue
		}
		if nb == 0xFF {
			continue
		}
		if nb >= 0xD0 && nb <= 0xD7 {
			continue
		}
		return nb, nil
	}
}

func (v *RenameInFileCmd) Run(globals *CLI) error {
	db, err := loadDB(globals.DB)
	if err != nil {
		return err
	}
	byHash := map[string][]FileRecordPath{}
	for p, rec := range db.Files {
		if rec.MD5 == "" {
			continue
		}
		byHash[rec.MD5] = append(byHash[rec.MD5], FileRecordPath{
			MD5:      rec.MD5,
			Size:     rec.Size,
			Modified: rec.Modified,
			Path:     p,
		})
	}
	var pairs [][2]string
	for _, ps := range byHash {
		if len(ps) > 1 {
			slices.SortFunc(ps, func(first, second FileRecordPath) int {
				return int(first.Modified - second.Modified)
			})
			pairs = append(
				pairs,
				[2]string{
					filepath.Base(ps[0].Path),
					filepath.Base(ps[len(ps)-1].Path),
				},
			)
		}
	}
	if len(pairs) == 0 {
		fmt.Println("no rename/duplicate candidates found")
		return nil
	}
	b, err := os.ReadFile(v.Path)
	if err != nil {
		return err
	}
	lines := strings.SplitAfter(string(b), "\n")
	for _, line := range lines {
		found := false
		for _, pair := range pairs {
			if !strings.Contains(line, pair[0]) {
				continue
			}
			altered := strings.Replace(line, pair[0], pair[1], 1)
			fmt.Print(altered)
			found = true
			break
		}
		if !found {
			fmt.Print(line)
		}
	}
	return nil
}

func isJpg(path string) bool {
	l := len(path)
	if l < 5 {
		return false
	}
	if path[l-1] != 'g' && path[l-1] != 'G' {
		return false
	}
	if path[l-2] == 'e' || path[l-2] == 'E' {
		if path[l-3] != 'p' && path[l-3] != 'P' {
			return false
		}
		if path[l-4] != 'j' && path[l-4] != 'J' {
			return false
		}
		return path[l-5] == '.'
	}
	if path[l-2] != 'p' && path[l-2] != 'P' {
		return false
	}
	if path[l-3] != 'j' && path[l-3] != 'J' {
		return false
	}
	return path[l-4] == '.'
}
