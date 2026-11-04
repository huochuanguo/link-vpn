package easyconnect

// ProbeTransport performs only the TLS handshake; it sends no account credentials.
func (c *Client) ProbeTransport() (uint16, uint16, error) {
	ctx, cancel := c.rawRequestContext()
	defer cancel()
	conn, err := c.tlsConn(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer conn.Close()
	state := conn.ConnectionState()
	return state.Version, state.CipherSuite, nil
}
