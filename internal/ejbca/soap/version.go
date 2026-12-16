package soap

import "context"

type getEjbcaVersionResponse struct {
	Return string `xml:"return"`
}

// Version returns EJBCA's version string, such as
// "EJBCA 9.1.1 Community (5045c834d0c99315db96d88d32cc449ff334b07f)".
func (c *Client) Version(ctx context.Context) (string, error) {
	var resp getEjbcaVersionResponse
	if err := c.Call(ctx, "getEjbcaVersion", nil, &resp); err != nil {
		return "", err
	}
	return resp.Return, nil
}
