import { acquire, DeploymentError } from "./client.mjs";
try {
  await acquire(process.env);
} catch (error) {
  console.error(error instanceof DeploymentError ? error.message : "Deployment exchange failed before receiving a valid lease.");
  process.exitCode = 1;
}
