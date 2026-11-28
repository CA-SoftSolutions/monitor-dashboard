import { defineCloudflareConfig } from "@opennextjs/cloudflare";

export default defineCloudflareConfig({
  // Incremental cache disabled — dashboard data is live D1 reads, no ISR needed.
  incrementalCache: "dummy",
});
