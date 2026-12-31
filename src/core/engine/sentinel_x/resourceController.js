'use strict';
/**
 * M1 RESOURCE / SAFETY CONTROLLER.
 * Bounds graph size, alias hops, time, memory. Signals budgetExceeded /
 * analysisTruncated into verdict completeness so UNKNOWN is honest.
 */
class ResourceController {
  constructor(params = {}) {
    this.maxTimeMs = params.maxTimeMs || 2000;
    this.maxMemoryBytes = params.maxMemoryBytes || 256 * 1024 * 1024;
    this.maxNodes = params.maxNodes || 500;
    this.maxEdges = params.maxEdges || 800;
    this.maxAliasHops = params.maxAliasHops || 8;
    this.maxWrites = params.maxWrites || 50;
    this.maxExecs = params.maxExecs || 50;
    this.startMs = Date.now();
  }
  timeUsed() { return Date.now() - this.startMs; }
  budgetExceeded() { return this.timeUsed() > this.maxTimeMs; }
  toOpts() {
    return { maxTimeMs: this.maxTimeMs, maxMemoryBytes: this.maxMemoryBytes, maxNodes: this.maxNodes, maxEdges: this.maxEdges, maxAliasHops: this.maxAliasHops, maxWrites: this.maxWrites, maxExecs: this.maxExecs };
  }
}

module.exports = { ResourceController };