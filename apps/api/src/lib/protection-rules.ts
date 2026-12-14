import { AppError, BuildRequest, ProtectionConfig } from '@bastion/shared';
import { z } from 'zod';

export const CustomerBuildRequest = BuildRequest.extend({
  uploadId: z.string().uuid(),
  protectionProfileId: z.string().uuid().optional(),
  config: ProtectionConfig.optional(),
}).refine((input) => Boolean(input.protectionProfileId) !== Boolean(input.config), {
  message: 'Specify exactly one of protectionProfileId and config.',
});

// Protect permits inline keep rules. Only the worker controls configuration,
// dictionary, input and output files and their paths.
const inlineDirectives = new Set([
  '-keep',
  '-keepclassmembers',
  '-keepclasseswithmembers',
  '-keepnames',
  '-keepclassmembernames',
  '-keepclasseswithmembernames',
  '-dontwarn',
  '-dontnote',
  '-keepattributes',
  '-renamesourcefileattribute',
  '-repackageclasses',
  '-allowaccessmodification',
  '-dontshrink',
  '-dontoptimize',
  '-dontobfuscate',
  '-assumenosideeffects',
  '-if',
]);

export function assertInlineProtectionRules(config: ProtectionConfig) {
  if (config.targets.some(({ pattern }) => /[\s{};@]/.test(pattern) || pattern.startsWith('-'))) {
    throw new AppError(
      'validation_failed',
      'Target selectors must be inline Java class or member patterns.',
    );
  }
  const rules = config.keepRules.replace(/#[^\r\n]*/g, '');
  const directives = [...rules.matchAll(/(?:^|[\s{};,])(-[a-zA-Z]+)/g)];
  if (
    rules.includes('@') ||
    /\p{Cc}/u.test(rules.replace(/[\t\r\n]/g, '')) ||
    directives.some(([, directive]) => !inlineDirectives.has(directive!))
  ) {
    throw new AppError(
      'validation_failed',
      'Use inline protection rules without external configuration or file directives.',
    );
  }
}
