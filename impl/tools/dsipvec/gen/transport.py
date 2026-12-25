"""Transport vectors — ws/1.0 binding (spec §13.2, §20.5; schema README checks 7, 8)."""
from __future__ import annotations

import json

from .. import fixtures as F
from .. import envelope as E
from .common import NOW, base, invite, hello_client, hello_relay, signed, default_context, vector, accept, reject, session_msg

APH, BPH = F.did("alice-phone"), F.did("bob-phone")


def tv(vid, desc, refs, env, expect, ctx=None, frame=None):
    inp = {"envelope": env}
    if frame is not None:
        inp["frame"] = frame
    return vector(f"transport/{vid}", "transport", desc, refs, ctx or default_context(), inp, expect)


def vectors() -> list[dict]:
    out = []
    hc = hello_client(on_behalf_of=F.BOB_WEB)
    hc_env = signed(hc, "bob-phone")
    hr_env = signed(hello_relay(hc["id"]), "relay", kid=F.web_kid(F.RELAY_WEB))

    out.append(tv("client-hello", "First envelope on a connection: client hello, device key, on_behalf_of delegation verified.",
                  ["§13.2"], hc_env, accept(type="hello", signer=BPH, identity=F.BOB_WEB)))
    out.append(tv("relay-hello-bound", "Relay hello whose in_reply_to matches the client hello id that was sent.", ["§13.2", "§20.5"],
                  hr_env, accept(type="hello", signer=F.RELAY_WEB, identity=F.RELAY_WEB), ctx=default_context(sent_hello_id=hc["id"])))
    spliced = signed(hello_relay(hello_client("other-client", frm=F.did("alice-phone"))["id"]), "relay", kid=F.web_kid(F.RELAY_WEB))
    out.append(tv("relay-hello-spliced", "Valid signed relay hello replayed from another connection: in_reply_to mismatch.", ["§13.2", "§20.5"],
                  spliced, reject("hello-in-reply-to-mismatch"), ctx=default_context(sent_hello_id=hc["id"])))
    out.append(tv("relay-hello-capabilities-wrong-constant", "Relay hello advertising max_envelope_bytes ≠ 524288.", ["§13.2"],
                  signed(hello_relay(hc["id"], max_envelope_bytes=65536), "relay", kid=F.web_kid(F.RELAY_WEB)),
                  reject("schema-invalid"), ctx=default_context(sent_hello_id=hc["id"])))
    out.append(tv("relay-hello-unknown-capability-ignored", "Unknown capability fields are ignored.", ["§13.2"],
                  signed(hello_relay(hc["id"], x_future_cap=True), "relay", kid=F.web_kid(F.RELAY_WEB)),
                  accept(type="hello", signer=F.RELAY_WEB, identity=F.RELAY_WEB), ctx=default_context(sent_hello_id=hc["id"])))

    # size cap
    inv = invite()
    small_env = signed(inv, "alice-phone")
    out.append(tv("frame-within-cap", "Ordinary invite frame, well under 524,288 bytes.", ["§13.2"],
                  small_env, accept(type="invite", signer=APH, identity=APH), frame=E.frame(small_env)))
    big = {**inv, "identity": {"display_name": "Alice", "claims": [{"blob": "x" * 400000}]}}
    big_env = signed(big, "alice-phone")
    out.append(tv("frame-over-cap", "Envelope whose text frame exceeds 524,288 bytes must be rejected before any other processing.",
                  ["§13.2"], big_env, reject("frame-too-large", "transport.envelope-too-large"), frame=E.frame(big_env)))
    # exactly at the cap: pad the display name until the frame is 524,288 bytes
    pad_len = 524288 - len(E.frame(signed({**inv, "identity": {"display_name": "Alice", "claims": [{"pad": ""}]}}, "alice-phone")))
    # base64 expands 3→4 bytes; find a payload padding that lands exactly on the cap
    exact_env = None
    for n in range(max(0, pad_len * 3 // 4 - 8), pad_len * 3 // 4 + 8):
        cand = signed({**inv, "identity": {"display_name": "Alice", "claims": [{"pad": "a" * n}]}}, "alice-phone")
        if len(E.frame(cand)) == 524288:
            exact_env = cand
            break
    if exact_env is not None:
        out.append(tv("frame-exactly-at-cap", "A 524,288-byte frame is allowed (limit is inclusive).", ["§13.2"],
                      exact_env, accept(type="invite", signer=APH, identity=APH), frame=E.frame(exact_env)))
    # §10.2 (spec-gap 255): the envelope's own members, each named once
    text = E.frame(small_env)
    other = E.frame(signed({**inv, "to": F.did("carol-phone")}, "alice-phone"))
    out.append(tv("frame-names-each-member-twice", "Two envelopes the signer signed, written as one object: a receiver that keeps the "
                  "first of two members with one name reads one message, a receiver that keeps the last the other, and both "
                  "signatures verify. It is no envelope.", ["§10.2", "§10.3"],
                  small_env, reject("envelope-shape"), frame=other[:-1] + "," + text[1:]))
    out.append(tv("frame-names-payload-twice-escaped", "One member twice, its name once with an escape: names are compared with their "
                  "escapes decoded, and the shape is judged before the signature.", ["§10.2", "§10.3"],
                  small_env, reject("envelope-shape"), frame=text.replace("{", '{"p\\u0061yload":"e30",', 1)))
    out.append(tv("frame-is-an-array", "The envelope's three strings in an array, in their order: a decoder that fills a record from "
                  "an array would take it. An envelope is an object.", ["§10.2"], small_env, reject("envelope-shape"),
                  frame=json.dumps([small_env[k] for k in ("protected", "payload", "signature")])))
    # §19.4: the introduction cap is of the text received (spec-gap 255)
    intro = signed(base("introduction", "intro-spaces", F.did("carol-phone"), ttl=604800, to=F.BOB_WEB,
                        identity={"display_name": "Carol"}), "carol-phone")
    itext = E.frame(intro)
    CPH = F.did("carol-phone")
    for vid, desc, size, exp in (
            ("introduction-spaced-to-cap", "An introduction whose frame is 32,768 bytes, most of them spaces between two members: "
             "it is within the cap.", 32768, accept(type="introduction", signer=CPH, identity=CPH)),
            ("introduction-spaced-over-cap", "One space more. The cap is of the text received, not of the envelope written "
             "compactly: it is what a holder stores.", 32769, reject("introduction-too-large"))):
        out.append(tv(vid, desc, ["§19.4", "§13.2"], intro, exp, frame=itext[:-1] + " " * (size - len(itext)) + "}"))

    # session traffic before hello
    out.append(tv("session-traffic-before-hello", "An invite arriving on a connection with no verified hello → transport.hello-required.",
                  ["§13.2"], small_env, reject("hello-required", "transport.hello-required"), ctx=default_context(hello_verified=False)))
    out.append(tv("session-traffic-after-hello", "Same invite after hello is verified.", ["§13.2"],
                  small_env, accept(type="invite", signer=APH, identity=APH), ctx=default_context(hello_verified=True)))
    out.append(tv("hello-itself-needs-no-prior-hello", "A hello is the one message permitted before binding.", ["§13.2"],
                  hc_env, accept(type="hello", signer=BPH, identity=F.BOB_WEB), ctx=default_context(hello_verified=False)))

    # §13.2 (spec-gap 219): a client hello is for the server it was sent to
    served = default_context(hello_uris=["wss://relay.example.com/dsip"], addressed_as=[F.RELAY_WEB])
    bound = accept(type="hello", signer=BPH, identity=F.BOB_WEB)
    refused = reject("hello-uri-not-served", "transport.hello-rejected")

    def hello_at(label, uri, **kw):
        return signed(hello_client(label, on_behalf_of=F.BOB_WEB, uri=uri, **kw), "bob-phone")

    out.append(tv("client-hello-uri-served", "The hello names a URI this server serves.", ["§13.2", "§20.5"], hc_env, bound, ctx=served))
    out.append(tv("client-hello-uri-of-another-server", "A hello sent to another server names that server's URI: it binds nothing here.",
                  ["§13.2", "§20.5"], hello_at("h-other", "wss://relay.other.example/dsip"), refused, ctx=served))
    out.append(tv("client-hello-uri-other-path", "The path is part of what is served.", ["§13.2"],
                  hello_at("h-path", "wss://relay.example.com/other"), refused, ctx=served))
    out.append(tv("client-hello-uri-other-port", "So is the port: 8443 is not the 443 that an absent port means.", ["§13.2"],
                  hello_at("h-port", "wss://relay.example.com:8443/dsip"), refused, ctx=served))
    out.append(tv("client-hello-uri-host-case-and-default-port", "The host compares without regard to case, and :443 is the absent port.",
                  ["§13.2"], hello_at("h-case", "wss://Relay.Example.COM:443/dsip"), bound, ctx=served))
    out.append(tv("client-hello-uri-path-case-differs", "The path compares exactly.", ["§13.2"],
                  hello_at("h-pcase", "wss://relay.example.com/DSIP"), refused, ctx=served))
    out.append(tv("client-hello-uri-no-path-is-root", "An absent path is the path /.", ["§13.2"],
                  hello_at("h-root", "wss://relay.example.com"), bound,
                  ctx=default_context(hello_uris=["wss://relay.example.com/"], addressed_as=[F.RELAY_WEB])))
    out.append(tv("client-hello-uri-one-of-several", "A server may serve several URIs.", ["§13.2"],
                  hello_at("h-second", "wss://relay.example.com:8443/dsip"), bound,
                  ctx=default_context(hello_uris=["wss://relay.example.com/dsip", "wss://relay.example.com:8443/dsip"])))
    out.append(tv("client-hello-uri-port-with-leading-zero", "Ports compare as numbers: :0443 is 443.", ["§13.2"],
                  hello_at("h-0443", "wss://relay.example.com:0443/dsip"), bound, ctx=served))
    out.append(tv("client-hello-uri-empty-port", "A colon with no port is not a URI of the form: it equals nothing.", ["§13.2"],
                  hello_at("h-noport", "wss://relay.example.com:/dsip"), refused, ctx=served))
    out.append(tv("client-hello-uri-with-userinfo", "Nor is one with userinfo before the host.", ["§13.2"],
                  hello_at("h-user", "wss://relay@relay.example.com/dsip"), refused, ctx=served))
    out.append(tv("client-hello-uri-ipv6-literal", "A bracketed IPv6 literal is a host; its hex digits compare without regard to case.",
                  ["§13.2"], hello_at("h-v6", "wss://[2001:DB8::1]:8443/dsip"), bound,
                  ctx=default_context(hello_uris=["wss://[2001:db8::1]:8443/dsip"])))
    out.append(tv("client-hello-uri-nothing-served", "A server that serves no URI takes no client hello.", ["§13.2"],
                  hc_env, refused, ctx=default_context(hello_uris=[])))
    out.append(tv("client-hello-to-this-server", "A hello MAY also name the server's DID.", ["§13.2"],
                  hello_at("h-to", "wss://relay.example.com/dsip", to=F.RELAY_WEB), bound, ctx=served))
    out.append(tv("client-hello-to-another-server", "A hello that names another server's DID is refused, whatever URI it names.",
                  ["§13.2"], hello_at("h-to-x", "wss://relay.example.com/dsip", to=F.BOB_WEB),
                  reject("misdirected", "transport.hello-rejected"), ctx=served))
    out.append(tv("relay-hello-names-no-uri", "The server's hello carries no uri: the rule is the client form's.", ["§13.2"],
                  hr_env, accept(type="hello", signer=F.RELAY_WEB, identity=F.RELAY_WEB),
                  ctx=default_context(sent_hello_id=hc["id"], hello_uris=["wss://relay.example.com/dsip"])))

    # hello replay
    out.append(tv("hello-replayed-duplicate-id", "Re-sent hello with an id already seen is a replay.", ["§13.2", "§12.9"],
                  hc_env, reject("duplicate-id"), ctx=default_context(seen_ids=[hc["id"]])))
    stale = hello_client("stale", on_behalf_of=F.BOB_WEB, at=NOW - 600, ttl=3600)
    out.append(tv("hello-stale-issued-at", "hello is subject to the replay window.", ["§13.2", "§12.9"],
                  signed(stale, "bob-phone"), reject("replay-window")))
    return out
