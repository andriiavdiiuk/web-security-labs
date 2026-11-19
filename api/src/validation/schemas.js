import * as z from "zod";

export const GetReportsQuerySchema = z.object({
    city: z.string().trim().min(1).max(64).optional()
});

export const GetStationsQuerySchema = z.object({
    city: z.string().trim().min(1).max(64).optional(),
    name: z.string().trim().min(1).max(100).optional(),
});

export const UserLoginSchema = z.object({
    username: z.string().trim().min(1).max(64),
    password: z.string().trim().min(1).max(256),
});

export const TelemetrySchema = z.object({
    pm25: z.number().min(0).max(1000).optional(),
    pm10: z.number().min(0).max(2000).optional(),
    no2: z.number().min(0).max(2000).optional(),
});

export const ImportReadingSchema = TelemetrySchema.extend({
    ts: z.iso.datetime({ offset: true }),
}).strict();

export const PutStationsNoteSchema = z.object({
    note: z.string().trim().max(1000),
});