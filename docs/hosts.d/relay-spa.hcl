# Relay path exposure for an SPA whose build uses base "/app".
#
# Public:
#   https://relay.example.com/app/...     -> this host, local path /app/...
#   https://relay.example.com/backend/... -> the engine at /v1/...
#
# The SPA must be built with base "/app" (Vite/SvelteKit `paths.base`). If the
# relay strips /app, the app redirects to /app and the browser loops.
domains = ["app.localhost"]

agent "edge" {
  relay          = "https://relay.example.com:8443"
  enroll         = "ss://tunnel/relay-enroll"
  local          = "https://127.0.0.1:443"
  local_insecure = true
}

route "/" {
  backend {
    server {
      address = "http://127.0.0.1:3000"   # the SPA server, built with base /app
    }
  }

  # Keep the SPA base in the request. With the default local_path "/", the
  # relay would forward /app/feed as /feed and the app would redirect to /app.
  expose "app" {
    via        = "edge"
    path       = true
    subdomain  = false
    local_path = "/app"
    local_host = "app.localhost"
  }

  # The app calls /backend/...; the engine serves /v1/...
  # local_path "/v1" turns /backend/users into /v1/users on api.localhost.
  # The local api.localhost host must route /v1 to the engine.
  expose "backend" {
    via        = "edge"
    path       = true
    subdomain  = false
    local_path = "/v1"
    local_host = "api.localhost"
  }
}
