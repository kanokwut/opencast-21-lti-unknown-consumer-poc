# Opencast 21.0: LTI 1.1 launch with an unknown consumer key verifies against an empty secret

Proof of concept for an authentication bypass in the LTI 1.1 filter that first shipped in Opencast 21.0.

Advisory: [GHSA-5hww-55f3-3fxf](https://github.com/opencast/opencast/security/advisories/GHSA-5hww-55f3-3fxf),
Critical, CVSS 4.0 9.3. Affects 21.0, fixed in **21.1**. Opencast 20.x and earlier are not affected.
This lab runs the affected release on loopback only; there is nothing here to point at a live system.

`Lti11AuthenticationFilter` verifies a launch against `OAuthConsumerDetailsService.getConsumerSecret(key)`.
For a key that is not configured, that returns null, and the OAuth library treats a null secret as an empty
one. So a launch with any unknown `oauth_consumer_key` and `oauth_signature_method=PLAINTEXT`,
`oauth_signature=&` is accepted, and the session is authenticated as `lti:<guid>:<user_id>` with the
roles named in the request. 20.x rejected unknown keys with "No consumer found for key".

## Run

    sh run.sh

Needs docker with compose, curl and python3. Everything binds to 127.0.0.1:8981.

`run.sh` starts `quay.io/opencast/allinone:21.0` and OpenSearch, with LTI enabled through the two files
in `etc/`:

| file | change from the 21.0 default |
| --- | --- |
| `etc/mh_default_org.xml` | `<ref bean="lti11AuthenticationFilter" />` uncommented, as the comment at lines 494-496 says |
| `etc/org.opencastproject.kernel.security.OAuthConsumerDetailsService.cfg` | one consumer, `moodle-key`, with its own secret |

The released image needs `OPENSEARCH_SERVER_HOST`, which `compose.yaml` sets. `run.sh` also appends
`org.opencastproject.opensearch.server.hostname=opensearch` to `custom.properties` before restarting
Opencast; that is belt and braces and sets the same value.

Then `forge.py` sends five launches and prints `/info/me.json` for each session:

| case | consumer key | signature | result |
| --- | --- | --- | --- |
| `ctl-real` | `moodle-key` | HMAC with the real secret | accepted |
| `ctl-wrong` | `moodle-key` | HMAC with an empty secret | 403 |
| `ctl-guess` | unknown | HMAC with the secret `guess` | 403 |
| `forged` | unknown | HMAC with an empty secret, key `&` | accepted, same user and roles as `ctl-real` |
| `forged-plain` | unknown | PLAINTEXT, signature `&` | accepted |

## Evidence

- `evidence/launch-default-roles.txt`: the five launch cases with the default role configuration.
- `evidence/launch-custom-roles.txt`: the same with the documented Instructor custom-role example enabled.
  The forged session also receives `ROLE_ADMIN_UI`, `ROLE_STUDIO` and the editor roles.
- `evidence/launch-plaintext.txt`: the PLAINTEXT case. Its extra roles were stored by earlier launches as
  the same user, which shows that LTI roles persist across launches.
- `evidence/impact-read.txt`, `evidence/impact-write.txt`: data access through the forged session, against
  a series and two published events whose ACL names only `COURSE-PHYS101_Instructor`. A forged Instructor
  session reads, downloads, edits, unpublishes and uploads. A forged session for another course, or as
  Learner, is refused. The event titles carried an internal tag that is shown here as `(lab)`.

## Clean up

    docker compose down -v

## Verified

The five cases above were re-run from a clean unzip on 2026-12-10 against the released images:

| | 21.0 | 21.2 |
| --- | --- | --- |
| `ctl-real` | accepted | accepted |
| `ctl-wrong`, `ctl-guess` | 403 | 403 |
| `forged`, `forged-plain` | **accepted** | **403** |
| `forged-nokey`, no `oauth_consumer_key` at all | not re-run | 403 |

A real consumer still launches on the fixed build, so the fix rejects unknown keys rather than disabling
LTI.

## License

[ECL-2.0](LICENSE), matching Opencast itself.

`etc/mh_default_org.xml` is Opencast's own shipped configuration file, taken from the 21.0 tree and
modified only to uncomment `<ref bean="lti11AuthenticationFilter" />`. It is Copyright The Apereo
Foundation, licensed under ECL-2.0, and is included here so the lab is reproducible.
