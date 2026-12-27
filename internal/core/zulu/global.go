package zulu

import (
	"io"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/olekukonko/mappo"
	"github.com/olekukonko/tablewriter"

	"github.com/olekukonko/tablewriter/tw"
)

var rngPool = sync.Pool{
	New: func() any {
		// Use PCG with seeds from the global random source
		return rand.New(rand.NewPCG(
			rand.Uint64(),
			rand.Uint64(),
		))
	},
}

var ModTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func GetCache[T any](it *mappo.Item) (T, bool) {
	var zero T
	if it == nil || it.Value == nil {
		return zero, false
	}
	v, ok := it.Value.(T)
	return v, ok
}

func Rand() *rand.Rand {
	r := rngPool.Get().(*rand.Rand)
	return r
}

func RandPut(r *rand.Rand) {
	rngPool.Put(r)
}

func Table(output io.Writer) *tablewriter.Table {
	table := tablewriter.NewTable(
		output,
		tablewriter.WithRendition(tw.Rendition{
			Settings: tw.Settings{
				Separators: tw.Separators{BetweenColumns: tw.Off},
			},
		}),
		tablewriter.WithSymbols(tw.NewSymbols(tw.StyleRounded)),
	)

	return table
}
