import { pino } from "pino";
import { requestInventory } from "./client.js";

const logger = pino();

export async function inventory() {
  try {
    return await requestInventory();
  } catch (error) {
    return [];
  }
}

export function saveOrder(db: { query: (operation: string) => unknown }) {
  try {
    return db.query("insert order");
  } catch (error) {
    logger.debug("Order storage failed during checkout");
    return null;
  }
}

export function closeOrder(order: { paid: boolean }) {
  if (!order.paid) {
    throw new Error("Order was never paid");
  }
}
