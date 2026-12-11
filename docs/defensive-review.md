# AppSec Research Harness defensive review

The OpenCode skill sets the review scope and pins a source revision. Specialists review individual security properties and return references to the relevant code. The orchestrator reconciles those references in a shared evidence ledger. Each record identifies the entry point, path variant, and property it supports.

Consider an export feature that accepts requests through an HTTP endpoint and processes them in a background worker. The following examples show what evidence each specialist would record during a source review.

## Execution Hunter

Check that the worker selects a fixed renderer and gives it structured options. Cite the renderer selection and the code that defines or validates the options.

## Access Control Hunter

Check organization ownership separately when creating an export and retrieving its output. Cite the server side policy decisions and identify the resources each decision covers.

## Data Boundary Hunter

Check that the database receives export filters as bound values. Cite the filter definition and the query call that binds it.

## State Integrity Hunter

Check that a repeated completion notification preserves the job state and publishes a single event. Cite the state transition and the idempotency rule that covers it.

## Trust and Crypto Hunter

Check that the service validates the signature and intended audience on export notifications. Cite the verification call and the configuration that defines the expected key and audience.
