package def

// MCP route protocol identifiers. These describe proxying an MCP backend with
// session affinity; they do not enable an MCP control plane on Agbero.
const (
	MCPSessionHeader = "Mcp-Session-Id"
	MCPSessionKey    = "header:" + MCPSessionHeader

	RouteProtocolHTTP = "http"
	RouteProtocolMCP  = "mcp"
)
