package envoy.authz

default allow = false

allow {
    input.attributes.request.http.method == "POST"
    input.attributes.request.http.headers["x-intent"] == "COMMAND_EXECUTION"
}
