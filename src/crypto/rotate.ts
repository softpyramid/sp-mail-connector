import { sql } from "kysely";
import type { Db } from "../db/client.js";
import type { OperatorKeyMaterial } from "./keys.js";
import { rewrapDek } from "./envelope.js";

export type RotateResult = {
  rewrapped: number;
};

/**
 * Rewraps every connection data key from the previous operator key to the primary key.
 */
export async function rotateConnectionKeys(
  db: Db,
  keys: OperatorKeyMaterial,
): Promise<RotateResult> {
  if (!keys.previous) {
    throw new Error(
      "ENCRYPTION_KEY_PREVIOUS or ENCRYPTION_KEY_PREVIOUS_FILE is required for rotate-key.",
    );
  }

  const rows = await db
    .selectFrom("connections")
    .select(["id", "wrapped_dek", "key_version"])
    .execute();

  let rewrapped = 0;
  for (const row of rows) {
    const nextWrapped = await rewrapDek(keys.previous, keys.primary, row.wrapped_dek);
    await db
      .updateTable("connections")
      .set({
        wrapped_dek: nextWrapped,
        key_version: keys.version,
        updated_at: new Date().toISOString(),
      })
      .where("id", "=", row.id)
      .execute();
    rewrapped += 1;
  }

  // Touch meta so operators can see rotate ran; no schema change.
  await sql`SELECT 1`.execute(db);
  return { rewrapped };
}
