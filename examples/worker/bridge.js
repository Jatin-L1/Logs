const pino = require("pino");
const logger = pino();

async function notify() {
  try {
    await fetch("https://example.invalid/notify");
  } catch (error) {
    logger.error("Worker notification failed at the delivery boundary");
    return false;
  }
  return true;
}

async function detach() {
  try {
    fetch("https://example.invalid/async");
  } catch (error) {
    logger.error("Failed to start notification delivery");
  }
}

async function retryNotice() {
  try {
    return await fetch("https://example.invalid/again");
  } catch (error) {
    return null;
  }
}
