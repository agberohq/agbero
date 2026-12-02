package def

// MCP route protocol identifiers. These describe proxying an MCP backend with
// session affinity; they do not enable an MCP control plane on Agbero.
const (
	RouteProtocolHTTP = "http"
	RouteProtocolMCP  = "mcp"

	MCPSessionHeader = "Mcp-Session-Id"
	MCPSessionKey    = "header:" + MCPSessionHeader
)
