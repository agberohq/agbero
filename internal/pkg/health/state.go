package health

const (
	StateHealthy State = iota
	StateDegraded
	StateUnhealthy
	StateDead
	StateUnknown
)

const (
	StatusDead      = "Dead"
	StatusDegraded  = "Degraded"
	StatusHealthy   = "Healthy"
	StatusUnhealthy = "Unhealthy"
	StatusUnknown   = "Unknown"
)

type Status string

type State int32

func (s State) Status() Status {
	switch s {
	case StateHealthy:
		return StatusHealthy
	case StateDegraded:
		return StatusDegraded
	case StateUnhealthy:
		return StatusUnhealthy
	case StateDead:
		return StatusDead
	case StateUnknown:
		fallthrough
	default:
		return StatusUnknown
	}
}

func (s State) String() string {
	return string(s.Status())
}
