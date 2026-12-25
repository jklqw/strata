package diff

import (
	"bytes"
	"container/heap"
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jklqw/strata/internal/manifest"
)

// EntrySource yields strictly sorted manifest entries in canonical bytes.Compare order.
type EntrySource interface {
	Next(ctx context.Context) (manifest.Entry, bool, error)
	Close() error
}

// EmptySource yields zero entries.
type EmptySource struct{}

// Next immediately reports EOF.
func (EmptySource) Next(context.Context) (manifest.Entry, bool, error) {
	return manifest.Entry{}, false, nil
}

// Close is a no-op.
func (EmptySource) Close() error { return nil }

// SliceSource streams a sorted slice of entries (primarily for tests).
type SliceSource struct {
	entries []manifest.Entry
	idx     int
}

// NewSliceSource constructs an EntrySource backed by a slice of manifest entries.
func NewSliceSource(entries []manifest.Entry) *SliceSource {
	return &SliceSource{entries: entries}
}

// Next returns the next entry in the slice.
func (s *SliceSource) Next(ctx context.Context) (manifest.Entry, bool, error) {
	if err := ctx.Err(); err != nil {
		return manifest.Entry{}, false, err
	}
	if s.idx >= len(s.entries) {
		return manifest.Entry{}, false, nil
	}
	ent := s.entries[s.idx]
	s.idx++
	return ent, true, nil
}

// Close releases slice references.
func (s *SliceSource) Close() error {
	s.entries = nil
	return nil
}

// MergeOptions configures a single bounded-memory streaming diff merge pass.
type MergeOptions struct {
	AgainstBaseOverlay     bool
	Prefix                 []byte
	ChangeFilter           string
	CursorLastPath         []byte
	HasCursor              bool
	Limit                  int
	TopN                   int
	NamespaceSize          uint32
	Deadline               time.Time
	CompareBaseFileContent func(ctx context.Context, leftBase, rightUpper *manifest.Entry) (bool, error)
}

// MergeOutput contains the computed Summary, page items, and cursor pagination state.
type MergeOutput struct {
	Summary         Summary
	Items           []EntryDiff
	LastItemRawPath []byte
	HasMore         bool
	Truncated       bool
	TruncatedReason string
}

// Merge performs a bounded-memory two-way sorted merge over left (before/base) and right (after/target)
// strictly sorted by raw path bytes without materializing maps of all entries.
func Merge(ctx context.Context, left, right EntrySource, opts MergeOptions) (MergeOutput, error) {
	if left == nil {
		left = EmptySource{}
	}
	if right == nil {
		right = EmptySource{}
	}
	topN := opts.TopN
	if topN <= 0 {
		topN = DefaultTopChanges
	}

	var (
		hasL, hasR       bool
		curL, curR       manifest.Entry
		prevL, prevR     []byte
		hasPrevL, hasPrR bool
		replacedPrefixes [][]byte

		out      MergeOutput
		topHeap  = &topDiffHeap{}
		itemCap  = min(max(opts.Limit, 0), 64)
		items    = make([]EntryDiff, 0, itemCap)
		lastPath []byte
	)
	heap.Init(topHeap)

	advanceL := func() error {
		ent, ok, err := left.Next(ctx)
		if err != nil {
			return err
		}
		if !ok {
			hasL = false
			curL = manifest.Entry{}
			return nil
		}
		if err := manifest.ValidateNamespaceIDs(ent.UID, ent.GID, opts.NamespaceSize); err != nil {
			return err
		}
		if hasPrevL && bytes.Compare(prevL, ent.Path) >= 0 {
			return fmt.Errorf("%w: left stream not strictly sorted at %x", manifest.ErrInvalidManifest, ent.Path)
		}
		prevL = append(prevL[:0], ent.Path...)
		hasPrevL = true
		curL = ent
		hasL = true
		return nil
	}

	advanceR := func() error {
		ent, ok, err := right.Next(ctx)
		if err != nil {
			return err
		}
		if !ok {
			hasR = false
			curR = manifest.Entry{}
			return nil
		}
		if err := manifest.ValidateNamespaceIDs(ent.UID, ent.GID, opts.NamespaceSize); err != nil {
			return err
		}
		if hasPrR && bytes.Compare(prevR, ent.Path) >= 0 {
			return fmt.Errorf("%w: right stream not strictly sorted at %x", manifest.ErrInvalidManifest, ent.Path)
		}
		prevR = append(prevR[:0], ent.Path...)
		hasPrR = true
		curR = ent
		hasR = true
		return nil
	}

	if err := advanceL(); err != nil {
		return out, err
	}
	if err := advanceR(); err != nil {
		return out, err
	}

	pruneReplaced := func(curKey []byte) {
		for len(replacedPrefixes) > 0 {
			top := replacedPrefixes[len(replacedPrefixes)-1]
			if bytes.Compare(curKey, top) > 0 && !bytes.HasPrefix(curKey, top) {
				replacedPrefixes = replacedPrefixes[:len(replacedPrefixes)-1]
				continue
			}
			break
		}
	}

	pushReplacedDir := func(dirPath []byte) {
		if !opts.AgainstBaseOverlay {
			return
		}
		pref := make([]byte, len(dirPath)+1)
		copy(pref, dirPath)
		pref[len(dirPath)] = '/'
		if len(replacedPrefixes) > 0 && bytes.Equal(replacedPrefixes[len(replacedPrefixes)-1], pref) {
			return
		}
		replacedPrefixes = append(replacedPrefixes, pref)
	}

	inReplaced := func(p []byte) bool {
		for i := len(replacedPrefixes) - 1; i >= 0; i-- {
			if bytes.HasPrefix(p, replacedPrefixes[i]) {
				return true
			}
		}
		return false
	}

	record := func(rawPath []byte, d EntryDiff) {
		if len(opts.Prefix) > 0 && !bytes.HasPrefix(rawPath, opts.Prefix) {
			return
		}
		if opts.ChangeFilter != "" && d.Change != opts.ChangeFilter {
			return
		}
		addDiffToSummary(&out.Summary, d)
		pushTopChange(topHeap, topN, d)

		if opts.HasCursor && bytes.Compare(rawPath, opts.CursorLastPath) <= 0 {
			return
		}
		if len(items) < opts.Limit {
			items = append(items, d)
			lastPath = append(lastPath[:0], rawPath...)
		} else if opts.Limit > 0 {
			out.HasMore = true
		}
	}

	var stepCount int64
	for hasL || hasR {
		stepCount++
		if !opts.Deadline.IsZero() && stepCount%256 == 0 && time.Now().After(opts.Deadline) {
			out.Truncated = true
			out.TruncatedReason = "scan_timeout"
			break
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			if errors.Is(ctxErr, context.DeadlineExceeded) {
				out.Truncated = true
				out.TruncatedReason = "scan_timeout"
				break
			}
			return out, ctxErr
		}

		var cmp int
		var minKey []byte
		switch {
		case hasL && hasR:
			cmp = bytes.Compare(curL.Path, curR.Path)
			if cmp <= 0 {
				minKey = curL.Path
			} else {
				minKey = curR.Path
			}
		case hasL:
			cmp = -1
			minKey = curL.Path
		default:
			cmp = 1
			minKey = curR.Path
		}

		pruneReplaced(minKey)

		switch {
		case cmp < 0:
			// Present only on left side.
			if opts.AgainstBaseOverlay {
				if inReplaced(curL.Path) {
					d := NewEntryDiff(curL.Path, ChangeDeleted)
					d.FromKind = curL.Kind.String()
					d.FromSize = curL.Size
					d.BytesDelta = -curL.Size
					d.ChangedFields = []string{"replaced_dir_child"}
					record(curL.Path, d)
				}
			} else {
				if curL.Kind == manifest.KindWhiteout {
					d := NewEntryDiff(curL.Path, ChangeAdded)
					d.FromKind = curL.Kind.String()
					d.ToKind = "base"
					d.ChangedFields = []string{"whiteout_removed"}
					record(curL.Path, d)
				} else {
					d := NewEntryDiff(curL.Path, ChangeDeleted)
					d.FromKind = curL.Kind.String()
					d.FromSize = curL.Size
					d.BytesDelta = -curL.Size
					record(curL.Path, d)
				}
			}
			if err := advanceL(); err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					out.Truncated = true
					out.TruncatedReason = "scan_timeout"
					goto done
				}
				return out, err
			}

		case cmp > 0:
			// Present only on right side.
			if curR.Kind == manifest.KindWhiteout {
				d := NewEntryDiff(curR.Path, ChangeDeleted)
				d.ToKind = curR.Kind.String()
				d.ChangedFields = []string{"whiteout"}
				record(curR.Path, d)
			} else {
				d := NewEntryDiff(curR.Path, ChangeAdded)
				d.ToKind = curR.Kind.String()
				d.ToSize = curR.Size
				d.BytesDelta = curR.Size
				if curR.Kind == manifest.KindDir && curR.Opaque {
					d.ChangedFields = []string{"opaque"}
				}
				record(curR.Path, d)
			}
			if err := advanceR(); err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					out.Truncated = true
					out.TruncatedReason = "scan_timeout"
					goto done
				}
				return out, err
			}

		default:
			// Matching path on both sides.
			if opts.AgainstBaseOverlay && curL.Kind == manifest.KindDir && (curR.Kind != manifest.KindDir || curR.Opaque) {
				pushReplacedDir(curL.Path)
			}
			d, changed, err := compareMatchingEntries(ctx, &curL, &curR, opts)
			if err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					out.Truncated = true
					out.TruncatedReason = "scan_timeout"
					goto done
				}
				return out, err
			}
			if changed {
				record(curR.Path, d)
			}
			if err := advanceL(); err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					out.Truncated = true
					out.TruncatedReason = "scan_timeout"
					goto done
				}
				return out, err
			}
			if err := advanceR(); err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					out.Truncated = true
					out.TruncatedReason = "scan_timeout"
					goto done
				}
				return out, err
			}
		}
	}

done:
	out.Summary.TopChanges = finalizeTopChanges(topHeap)
	out.Summary.NetBytesDelta = out.Summary.AddedBytes + (out.Summary.ModifiedBytes - out.Summary.ModifiedFromBytes) - out.Summary.DeletedBytes
	out.Items = items
	if len(lastPath) > 0 {
		out.LastItemRawPath = append([]byte(nil), lastPath...)
	}
	return out, nil
}

func compareMatchingEntries(ctx context.Context, left, right *manifest.Entry, opts MergeOptions) (EntryDiff, bool, error) {
	if right.Kind == manifest.KindWhiteout {
		if left.Kind == manifest.KindWhiteout {
			// Whiteouts compare by kind only, ignoring host UID/GID/mtime.
			return EntryDiff{}, false, nil
		}
		d := NewEntryDiff(right.Path, ChangeDeleted)
		d.FromKind = left.Kind.String()
		d.ToKind = right.Kind.String()
		d.FromSize = left.Size
		d.BytesDelta = -left.Size
		d.ChangedFields = []string{"whiteout"}
		return d, true, nil
	}
	if left.Kind == manifest.KindWhiteout {
		d := NewEntryDiff(right.Path, ChangeAdded)
		d.FromKind = left.Kind.String()
		d.ToKind = right.Kind.String()
		d.ToSize = right.Size
		d.BytesDelta = right.Size
		d.ChangedFields = []string{"whiteout_replaced"}
		return d, true, nil
	}

	if left.Kind != right.Kind {
		d := NewEntryDiff(right.Path, ChangeTypeChanged)
		d.FromKind = left.Kind.String()
		d.ToKind = right.Kind.String()
		d.FromSize = left.Size
		d.ToSize = right.Size
		d.BytesDelta = right.Size - left.Size
		d.ChangedFields = []string{"kind"}
		return d, true, nil
	}

	metaFields := compareMetadata(left, right)
	switch right.Kind {
	case manifest.KindDir:
		if opts.AgainstBaseOverlay && right.Opaque {
			fields := append([]string{"opaque"}, metaFields...)
			d := NewEntryDiff(right.Path, ChangeModified)
			d.FromKind = left.Kind.String()
			d.ToKind = right.Kind.String()
			d.ChangedFields = fields
			return d, true, nil
		}
		if left.Opaque != right.Opaque {
			metaFields = append(metaFields, "opaque")
		}
		if len(metaFields) == 0 {
			return EntryDiff{}, false, nil
		}
		d := NewEntryDiff(right.Path, ChangeMetadata)
		d.FromKind = left.Kind.String()
		d.ToKind = right.Kind.String()
		d.ChangedFields = metaFields
		return d, true, nil

	case manifest.KindSymlink, manifest.KindHardlink:
		targetChanged := !bytes.Equal(left.LinkTarget, right.LinkTarget)
		if !targetChanged && len(metaFields) == 0 {
			return EntryDiff{}, false, nil
		}
		change := ChangeMetadata
		var fields []string
		if targetChanged {
			change = ChangeModified
			fields = append(fields, "link_target")
		}
		fields = append(fields, metaFields...)
		d := NewEntryDiff(right.Path, change)
		d.FromKind = left.Kind.String()
		d.ToKind = right.Kind.String()
		d.ChangedFields = fields
		return d, true, nil

	case manifest.KindFile:
		var contentChanged bool
		switch {
		case left.Size != right.Size:
			contentChanged = true
		case opts.AgainstBaseOverlay && opts.CompareBaseFileContent != nil:
			same, err := opts.CompareBaseFileContent(ctx, left, right)
			if err != nil {
				return EntryDiff{}, false, err
			}
			contentChanged = !same
		case !ExtentsEqual(left.Extents, right.Extents):
			contentChanged = true
		}

		if !contentChanged && len(metaFields) == 0 {
			return EntryDiff{}, false, nil
		}
		change := ChangeMetadata
		var fields []string
		if contentChanged {
			change = ChangeModified
			fields = append(fields, "content")
		}
		fields = append(fields, metaFields...)
		d := NewEntryDiff(right.Path, change)
		d.FromKind = left.Kind.String()
		d.ToKind = right.Kind.String()
		d.FromSize = left.Size
		d.ToSize = right.Size
		d.BytesDelta = right.Size - left.Size
		d.ChangedFields = fields
		return d, true, nil
	}

	return EntryDiff{}, false, nil
}

func compareMetadata(left, right *manifest.Entry) []string {
	var fields []string
	if left.Mode != right.Mode {
		fields = append(fields, "mode")
	}
	if left.UID != right.UID {
		fields = append(fields, "uid")
	}
	if left.GID != right.GID {
		fields = append(fields, "gid")
	}
	if left.MtimeNs != right.MtimeNs {
		fields = append(fields, "mtime")
	}
	if !xattrsEqual(left.Xattrs, right.Xattrs) {
		fields = append(fields, "xattrs")
	}
	return fields
}

func xattrsEqual(a, b []manifest.Xattr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || !bytes.Equal(a[i].Value, b[i].Value) {
			return false
		}
	}
	return true
}

// ExtentsEqual compares two sparse/data extent sequences strictly by kind, offset, length, and chunk IDs.
func ExtentsEqual(a, b []manifest.Extent) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Kind != b[i].Kind || a[i].Offset != b[i].Offset || a[i].Length != b[i].Length {
			return false
		}
		if len(a[i].Chunks) != len(b[i].Chunks) {
			return false
		}
		for j := range a[i].Chunks {
			if a[i].Chunks[j].ChunkID != b[i].Chunks[j].ChunkID ||
				a[i].Chunks[j].PlaintextLen != b[i].Chunks[j].PlaintextLen {
				return false
			}
		}
	}
	return true
}

func addDiffToSummary(s *Summary, d EntryDiff) {
	s.TotalChanges++
	switch d.Change {
	case ChangeAdded:
		s.AddedCount++
		s.AddedBytes += max64(0, d.ToSize)
	case ChangeModified:
		s.ModifiedCount++
		s.ModifiedFromBytes += max64(0, d.FromSize)
		s.ModifiedBytes += max64(0, d.ToSize)
	case ChangeDeleted:
		s.DeletedCount++
		s.DeletedBytes += max64(0, d.FromSize)
	case ChangeTypeChanged:
		s.TypeChangedCount++
		s.TypeChangedBytes += max64(d.FromSize, d.ToSize)
	case ChangeMetadata:
		s.MetadataCount++
		s.MetadataBytes += max64(0, d.ToSize)
	}
}

func entryImpactBytes(d EntryDiff) int64 {
	return max64(d.FromSize, d.ToSize)
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

type topDiffHeap []EntryDiff

func (h topDiffHeap) Len() int { return len(h) }
func (h topDiffHeap) Less(i, j int) bool {
	impI, impJ := entryImpactBytes(h[i]), entryImpactBytes(h[j])
	if impI != impJ {
		return impI < impJ
	}
	return h[i].RawPathB64 > h[j].RawPathB64
}
func (h topDiffHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *topDiffHeap) Push(x any)   { *h = append(*h, x.(EntryDiff)) }
func (h *topDiffHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

func pushTopChange(h *topDiffHeap, limit int, d EntryDiff) {
	if limit <= 0 {
		return
	}
	if h.Len() < limit {
		heap.Push(h, d)
		return
	}
	top := (*h)[0]
	if entryImpactBytes(d) > entryImpactBytes(top) {
		(*h)[0] = d
		heap.Fix(h, 0)
	}
}

func finalizeTopChanges(h *topDiffHeap) []EntryDiff {
	out := make([]EntryDiff, h.Len())
	copy(out, *h)
	sort.Slice(out, func(i, j int) bool {
		impI, impJ := entryImpactBytes(out[i]), entryImpactBytes(out[j])
		if impI != impJ {
			return impI > impJ
		}
		return out[i].RawPathB64 < out[j].RawPathB64
	})
	return out
}
