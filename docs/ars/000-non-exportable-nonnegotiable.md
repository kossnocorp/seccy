# ADR-000 Private and symmetric keys must be non-exportable

Support a flow only if every private or symmetric key Seccy uses stays inside
its originating hardware from creation through use. Software may request an
operation, but must never be able to read the key or move it to another device.

A managed secret may be readable when the feature requires its value. This
exception applies to the secret itself, never to a key used to protect it.
