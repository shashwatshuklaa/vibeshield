export interface SendInvitationEmailInput {
  toEmail: string;
  organizationName: string;
  role: string;
  inviteUrl: string;
  expiresAt: Date;
}

export interface InvitationDeliveryResult {
  delivered: boolean;
  mode: 'configured' | 'not_configured';
  reason?: string;
}

export interface InvitationDeliveryProvider {
  sendInvitationEmail(input: SendInvitationEmailInput): Promise<InvitationDeliveryResult>;
}

/**
 * Default invitation delivery provider when no SMTP / transactional email provider is configured.
 * Never fabricates successful email delivery.
 */
export function createNoopInvitationDeliveryProvider(): InvitationDeliveryProvider {
  return {
    async sendInvitationEmail(): Promise<InvitationDeliveryResult> {
      return {
        delivered: false,
        mode: 'not_configured',
        reason:
          'Email delivery provider is not configured on this server. Copy and share the one-time invitation link directly with the invitee.',
      };
    },
  };
}
