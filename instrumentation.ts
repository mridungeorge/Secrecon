/** Next.js server start-up hook. The scheduler is opt-in: nothing runs unattended unless SECRECON_SCHEDULER=1. */
export async function register() {
  if (process.env.NEXT_RUNTIME === "nodejs" && process.env.SECRECON_SCHEDULER === "1") {
    const { startScheduler } = await import("./lib/scheduler");
    startScheduler();
  }
}
