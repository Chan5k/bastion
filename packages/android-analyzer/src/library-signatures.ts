import type { CompatRecommendation, DetectedLibrary } from './types.js';

/**
 * Library detection is signature-based on Gradle dependency coordinates. Each
 * signature carries an optional compatibility recommendation — but we NEVER
 * auto-generate keep rules; we surface them for the user to review and accept.
 */
interface Signature {
  id: string;
  displayName: string;
  category: DetectedLibrary['category'];
  /** Substrings matched (case-insensitive) against dependency coordinates. */
  coordinates: string[];
  recommendation?: Omit<CompatRecommendation, 'library'>;
}

export const LIBRARY_SIGNATURES: Signature[] = [
  {
    id: 'retrofit',
    displayName: 'Retrofit',
    category: 'network',
    coordinates: ['com.squareup.retrofit2'],
    recommendation: {
      severity: 'warning',
      message:
        'Retrofit uses annotations and reflection on service interfaces. Response/DTO models must be kept if serialized by name.',
      suggestedKeepRules: [
        '-keepattributes Signature, RuntimeVisibleAnnotations, AnnotationDefault',
        '# Keep your Retrofit service interfaces:',
        '# -keep interface com.yourpackage.**.api.** { *; }',
      ],
    },
  },
  {
    id: 'okhttp',
    displayName: 'OkHttp',
    category: 'network',
    coordinates: ['com.squareup.okhttp3'],
  },
  {
    id: 'gson',
    displayName: 'Gson',
    category: 'serialization',
    coordinates: ['com.google.code.gson'],
    recommendation: {
      severity: 'warning',
      message:
        'Gson maps JSON fields to class field names via reflection. Obfuscating model field names will break (de)serialization unless models are kept or use @SerializedName.',
      suggestedKeepRules: [
        '-keepattributes Signature',
        '# Keep fields of your data models, e.g.:',
        '# -keepclassmembers class com.yourpackage.model.** { <fields>; }',
      ],
    },
  },
  {
    id: 'moshi',
    displayName: 'Moshi',
    category: 'serialization',
    coordinates: ['com.squareup.moshi'],
    recommendation: {
      severity: 'info',
      message:
        'Moshi with codegen is obfuscation-friendly. Reflective Moshi (moshi-kotlin) needs model classes kept.',
      suggestedKeepRules: ['-keepattributes *Annotation*'],
    },
  },
  {
    id: 'kotlinx-serialization',
    displayName: 'kotlinx.serialization',
    category: 'serialization',
    coordinates: ['org.jetbrains.kotlinx:kotlinx-serialization'],
    recommendation: {
      severity: 'info',
      message: 'kotlinx.serialization uses generated serializers and is generally obfuscation-safe.',
      suggestedKeepRules: [],
    },
  },
  {
    id: 'hilt',
    displayName: 'Hilt',
    category: 'di',
    coordinates: ['com.google.dagger:hilt'],
    recommendation: {
      severity: 'info',
      message: 'Hilt ships consumer keep rules; generated components are handled automatically.',
      suggestedKeepRules: [],
    },
  },
  {
    id: 'dagger',
    displayName: 'Dagger',
    category: 'di',
    coordinates: ['com.google.dagger:dagger'],
  },
  {
    id: 'room',
    displayName: 'Room',
    category: 'db',
    coordinates: ['androidx.room'],
    recommendation: {
      severity: 'info',
      message: 'Room generates DAOs/entities and ships its own keep rules.',
      suggestedKeepRules: [],
    },
  },
  {
    id: 'workmanager',
    displayName: 'WorkManager',
    category: 'async',
    coordinates: ['androidx.work'],
    recommendation: {
      severity: 'warning',
      message:
        'Workers are instantiated reflectively by class name. Keep your ListenableWorker subclasses.',
      suggestedKeepRules: [
        '# -keep class * extends androidx.work.ListenableWorker { <init>(...); }',
      ],
    },
  },
  {
    id: 'firebase',
    displayName: 'Firebase',
    category: 'firebase',
    coordinates: ['com.google.firebase'],
    recommendation: {
      severity: 'warning',
      message:
        'Firebase (esp. Firestore/Realtime DB) maps documents to model classes reflectively. Keep model classes used with toObject()/getValue().',
      suggestedKeepRules: ['# -keep class com.yourpackage.model.** { *; }'],
    },
  },
  {
    id: 'compose',
    displayName: 'Jetpack Compose',
    category: 'ui',
    coordinates: ['androidx.compose'],
  },
  {
    id: 'coroutines',
    displayName: 'Kotlin Coroutines',
    category: 'async',
    coordinates: ['org.jetbrains.kotlinx:kotlinx-coroutines'],
  },
];
