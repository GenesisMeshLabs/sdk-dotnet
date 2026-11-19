### Fixed

- **The client does not follow redirects.** The HTTP handler the client
  creates followed a `301`, `302`, `303`, `307` or `308`, so a signed admin
  request (its signature and nonce, and on a `307` or `308` its body too) was
  sent on to the origin the answer named, and that origin's answer was
  returned as the NA's. A redirect now comes back as a `GenesisMeshException`
  with the code `unexpected_redirect`, its status and where it pointed. It is
  not retried, and a record an outbox was submitting stays pending.
  `Health.Endpoints` reports such an endpoint as reachable and not ready.

### Upgrading

- **Set `AllowAutoRedirect` to false on your own handler.** A handler or
  `HttpClient` you pass in `ClientOptions.HttpHandler` or
  `ClientOptions.HttpClient` keeps its own setting; the default of
  `SocketsHttpHandler` and `HttpClientHandler` is to follow redirects.
- **A base URL that redirects stops working.** If your `BaseUrl` relied on a
  redirect (`http` to `https`, a trailing path), set it to the final address.
