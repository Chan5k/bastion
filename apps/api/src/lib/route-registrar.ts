import type { FastifyInstance } from 'fastify';

/** The subset of Fastify used by shared customer and dashboard handlers. */
export type RouteRegistrar = Pick<FastifyInstance, 'get' | 'post' | 'put' | 'patch' | 'delete'>;
