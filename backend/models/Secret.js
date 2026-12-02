import mongoose from 'mongoose';

const secretSchema = new mongoose.Schema(
  {
    encryptedData: {
      type: String,
      required: [true, 'Encrypted secret payload is required']
    },
    iv: {
      type: String,
      required: [true, 'Initialization Vector (IV) is required']
    },
    pinHash: {
      type: String,
      default: null
    },
    expiresAt: {
      type: Date,
      required: [true, 'Expiration timestamp is required']
    },
    burnAfterRead: {
      type: Boolean,
      default: true
    },
    viewCount: {
      type: Number,
      default: 0
    },
    maxViews: {
      type: Number,
      default: 1
    }
  },
  {
    timestamps: true
  }
);

// MongoDB TTL (Time-To-Live) index on `expiresAt`
// Automatically deletes documents once `expiresAt` is reached
secretSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

const Secret = mongoose.model('Secret', secretSchema);

export default Secret;
