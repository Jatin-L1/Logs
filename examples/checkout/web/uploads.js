import fs from "node:fs";
import pino from "pino";

const logger = pino();

export function persistExport(path, data) {
  try {
    fs.writeFileSync(path, data);
  } catch (error) {
    logger.error("Could not persist export at upload boundary");
    return false;
  }
  return true;
}

export function logRequest(request) {
  logger.info({ authorization: request.headers.authorization });
}
