<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/corona-banner-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/corona-banner-light.png">
    <img alt="HELIOSPHERE SECURITY CORONA" src="assets/corona-banner-dark.png" width="100%">
  </picture>
</p>

# corona

RFC 8555 Cloudflare DNS-01 ACME v2 certificate client in Rust (`#![forbid(unsafe_code)]`), replacing `edge_acme.py` and Python in the edge proxy container.

- **License:** [GPL-3.0-only](LICENSE)
- **Contract:** [docs/CONTRACT.md](docs/CONTRACT.md)

# Notes
This currently only supports automated calls to the Cloudflare API for creating the TXT record, thereby verifying ownership. We will add more DNS providers over time. 
 
It is also entirely optional to use Let's Encrypt, and you can use any ACME server you want. 

# PQC Note
Given that the default provider is Let's Encrypt, we dont fully support PQC yet. We have defaulted to `p384`, which NIST and NSA have recommended for years before the recent AI-assisted cryptanalysis findings (which I might add, none of us have actually seen). 

We will fully support Merkle Tree Certificates (MTCs) once Let's Encrypt pushes those out to production. No Web PKI CA currently supports MTCs. Our best mid-term option is longer key lengths. 

If you have compliance requirements or legacy requirements, you can also use RSA keys. We recommend using atleast RSA-3072, but RSA-4096 is preferred. 

As for the actual risk of store-now, decrypt later. There's an entire blog post on that. We'll implement the latest standards, but believe the risk is much lower for most organizations than publicized.

# CAA Note
If your org restricts what certificate authories can issue certificates for your domain, you may need to update your CAA record to allow Let's Encrypt. 

[Certification Authority Authorization (CAA)](https://letsencrypt.org/docs/caa/)
