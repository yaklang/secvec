package plans

import "github.com/yaklang/minirehs/ragel"

// ChunkProjection distinguishes a usable body prefix from a fully
// consumed message. Facts and Consumed always refer to the wire view.
// Prefix is owned by the caller (or by the supplied reservation).
type ChunkProjection struct {
	Prefix                      []byte
	Consumed, Micro             int
	Facts                       ragel.ChunkFacts
	Available, Partial, Limited bool
}

// ChunkObserver consumes ordered framing events, including the trailer
// section. Passing nil requests only the body prefix and stops at the
// zero line. A short capture may also be limited by the decoded budget.
type ChunkObserver struct {
	Reserve func(int) []byte
	Leading func()
	Size    func(ragel.ChunkLine)
	Short   func(int)
	Data    func(ragel.GrammarSpan)
	Trailer func(ragel.PropertyEvent)
}

// ReadChunks materializes a bounded prefix from the same event sequence
// used by RequestChunks. No second pass looks for sizes or delimiters.
// A nonpositive limit selects the standard standalone 64 KiB budget.
func ReadChunks(raw []byte, limit int, obs *ChunkObserver) (v ChunkProjection) {
	if limit <= 0 {
		limit = 64 << 10
	}
	var r ragel.ChunkReader
	if err := r.Reset(RequestChunks(), 0, limit); err != nil {
		v.Facts.Status = ragel.Invalid
		return
	}
	for !r.Done() {
		var e ragel.ChunkEvent
		n, ok, err := r.Next(raw[v.Consumed:], true, &e)
		if obs != nil && v.Consumed == 0 && r.Facts().LeadingSpace && obs.Leading != nil {
			obs.Leading()
		}
		v.Consumed += n
		if err != nil {
			break
		}
		if !ok {
			continue
		}
		switch e.Kind {
		case ragel.ChunkSize:
			l := e.Line
			if obs != nil && obs.Size != nil {
				obs.Size(l)
			}
			if l.BadSize {
				continue
			}
			if l.Size == 0 {
				if obs == nil {
					v.Available = true
					v.Facts = r.Facts()
					return
				}
				continue
			}
			if l.Size <= 3 {
				v.Micro++
			}
			remaining, space := len(raw)-v.Consumed, limit-len(v.Prefix)
			if v.Prefix == nil {
				take := int(min(l.Size, uint64(remaining), uint64(space)))
				size := min(remaining, limit, max(take, 4096))
				if obs != nil && obs.Reserve != nil {
					v.Prefix = obs.Reserve(size)[:0]
				} else {
					v.Prefix = make([]byte, 0, size)
				}
			}
			if l.Size > uint64(min(remaining, space)) {
				v.Partial = true
				v.Limited = remaining >= space
				if obs != nil && l.Size > uint64(remaining) && obs.Short != nil {
					obs.Short(v.Consumed)
				}
				if remaining == 0 || space == 0 {
					v.Available = true
					v.Facts = r.Facts()
					return
				}
			}
		case ragel.ChunkData:
			d := e.Data
			if obs != nil && obs.Data != nil {
				obs.Data(d)
			}
			v.Prefix = append(v.Prefix, raw[d.RawStart:d.RawEnd]...)
			if v.Partial {
				v.Available = true
				v.Facts = r.Facts()
				return
			}
		case ragel.ChunkTrailer:
			if obs != nil && obs.Trailer != nil {
				obs.Trailer(e.Trailer)
			}
		}
	}
	v.Facts = r.Facts()
	v.Available = v.Facts.Last || len(v.Prefix) != 0
	return
}

// ReadRecordChunks accepts only a complete embedded record. It applies
// the record limits to the same size events as the live body reader.
// The result reuses storage from its beginning when capacity permits.
// A partial or rejected record never exposes its prefix to the caller.
func ReadRecordChunks(raw, storage []byte) ([]byte, bool) {
	const recordLimit = 1024
	valid := true
	obs := ChunkObserver{
		Reserve: func(int) []byte { return storage[:0] },
		Size: func(line ragel.ChunkLine) {
			if line.Extension || line.Digits > 4 || line.Size > 512 {
				valid = false
			}
		},
	}
	v := ReadChunks(raw, recordLimit, &obs)
	f := v.Facts
	if !valid || v.Partial || f.Status != 0 || !f.Complete || f.Trailers != 0 || f.Next != len(raw) {
		return nil, false
	}
	return v.Prefix, true
}
