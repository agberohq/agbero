package resource

import (
	"github.com/olekukonko/jack"

	"github.com/agberohq/agbero/internal/core/alaye"
)

type Patience struct {
	Route *alaye.Route
	doc   *jack.Doctor
}
