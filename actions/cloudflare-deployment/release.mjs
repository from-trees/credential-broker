import { release } from "./client.mjs";
try {
  await release(process.env);
} catch {
  console.error(
    "Deployment lease cleanup failed. Check the broker and the run's token expiry.",
  );
  process.exitCode = 1;
}
