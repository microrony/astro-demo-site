/**
 * Bot Blocker Configuration
 * 
 * Configure bot detection and blocking rules here.
 * Add known malicious IPs, adjust rate limits, and customize detection patterns.
 */

export interface BotBlockerConfig {
	// Known blocked IPs (add the Hong Kong bot IP here)
	blockedIPs: string[];
	
	// Rate limiting configuration
	rateLimit: {
		maxRequests: number;
		windowMs: number;
	};
	
	// Whether to block asset requests from bots
	blockAssetRequests: boolean;
	
	// Response status code for detected bots (410 = Gone, 403 = Forbidden)
	botResponseStatus: 410 | 403;
	
	// Log bot attempts
	logBotAttempts: boolean;
}

export const botBlockerConfig: BotBlockerConfig = {
	// Add your known malicious IPs here (e.g., the Hong Kong bot IP)
	blockedIPs: [
		// Example: '123.456.789.0',
		// Add the Hong Kong bot IP address here
	],
	
	rateLimit: {
		maxRequests: 10, // Max requests per window
		windowMs: 60000, // 1 minute window (60,000 ms)
	},
	
	blockAssetRequests: true, // Block requests to assets (.jpg, .png, .css, .js, etc.)
	
	botResponseStatus: 410, // 410 Gone is better for stopping retries
	
	logBotAttempts: true, // Set to false in production if you don't want console logs
};
