### Fixed

- **The client does not follow redirects.** The HTTP handler the client
  creates followed a `301`, `302`, `307` or `308`, so a signed admin request
  (its signature, nonce and body, a `POST` included) was sent on to the origin
  the answer named, and that origin's answer was returned as the NA's. A
  redirect now comes back as a `GenesisMeshException` with its status.

### Upgrading

- **Set `AllowAutoRedirect` to false on your own handler.** A handler or
  `HttpClient` you pass in `ClientOptions.HttpHandler` or
  `ClientOptions.HttpClient` keeps its own setting; the default of
  `SocketsHttpHandler` and `HttpClientHandler` is to follow redirects.
- **A base URL that redirects stops working.** If your `BaseUrl` relied on a
  redirect (`http` to `https`, a trailing path), set it to the final address.
