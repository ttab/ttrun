package main

// remoteRequest is sent from the client over the SSH session channel,
// one JSON object per line.
type remoteRequest struct {
	Action  string `json:"action"`
	EnvFile []byte `json:"envfile,omitempty"`
	Profile string `json:"profile,omitempty"`
}

// remoteResponse is the server's reply, also line-delimited JSON.
type remoteResponse struct {
	Env   []string `json:"env,omitempty"`
	Error string   `json:"error,omitempty"`
}

const (
	actionResolve = "resolve"
)
