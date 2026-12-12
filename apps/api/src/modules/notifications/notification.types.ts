import { HttpError } from '../../utils/http-error.js';

export class NotificationError extends HttpError {
  constructor(statusCode: number, code: string, message: string, details?: unknown) {
    super(statusCode, code, message, details);
    this.name = 'NotificationError';
  }
}
