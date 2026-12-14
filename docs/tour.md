# Egress Lock in one minute

[Watch or download the 1080p recording](https://github.com/SativusCrocus/Egress-Lock/raw/refs/heads/main/web/Egress-Lock.mp4) · [Return to the README](../README.md)

The film uses sample policies, on-screen text and instrumental music. Open the [local simulator](../web/index.html) and select **Watch tour** to jump between chapters.

## 00:00 · What leaves your app?

The opening screen shows the source, policy and egress layers. Select **Compare policies** to begin a local review. Files stay in the browser.

## 00:08 · Compare policies

The approved baseline appears on the left. The candidate on the right adds an S3 destination. Select **Review changes**. The worker now lists Amazon S3 on TCP port 443. Check the route before merging. Search for `s3` to isolate the new rule. Export keeps the full review in JSON.

## 00:24 · Investigate a metadata probe

The **Metadata probe** sample records a request to instance metadata. Inspect the process behind it. The **Clean deploy** sample keeps the same endpoints. Check limits and defaults separately.

## 00:34 · Estimate routing costs

The slider moves to 10 TB of eligible traffic. At an illustrative $45 per TB, moving that traffic off a paid NAT route could avoid $450 per month in processing fees. Confirm the route and regional price before projecting savings.

## 00:40 · Follow the architecture

The top row shows how the CLI learns from traffic reaching the proxy and DNS stub. It sorts and seals the rules. A CI job can compare the candidate against the reviewed lockfile.

The lower row shows the experimental runtime. Probe host capabilities, load policy state and verify eBPF attachment independently. A missing object or failed load can select a mock engine. Keep independent network controls in place.

## 00:53 · Try the CLI

The final screen shows the **Compare** command. Build the CLI and run the included examples without attaching kernel programs.

```sh
make build
./bin/egress-lock diff --lock examples/base.json --candidate examples/candidate.json
```
