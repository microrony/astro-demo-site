import type { MiddlewareHandler } from 'astro';
import { botBlockerConfig } from './config/bot-blocker.config';

// In-memory store for blocked IPs and rate limiting
// In production, consider using Redis or a proper cache
const blockedIPs = new Set<string>(botBlockerConfig.blockedIPs);
const requestCounts = new Map<string, { count: number; resetTime: number }>();

// Known bot user agents and patterns
const BOT_PATTERNS = [
	/headless/i,
	/chrome\/.*Headless/i,
	/puppeteer/i,
	/playwright/i,
	/selenium/i,
	/webdriver/i,
	/phantomjs/i,
	/crawler/i,
	/scraper/i,
	/bot/i,
	/spider/i,
];

// Headless Chrome specific patterns
const HEADLESS_CHROME_PATTERNS = [
	/HeadlessChrome/i,
	/chrome.*headless/i,
	/Chrome-Lighthouse/i,
];

// Suspicious headers that indicate bots
const BOT_HEADERS = [
	'x-requested-with',
	'x-forwarded-for',
	'via',
];

function isBot(userAgent: string | null, headers: Headers): boolean {
	if (!userAgent) {
		// Missing user agent is suspicious
		return true;
	}

	// Check for headless Chrome patterns
	for (const pattern of HEADLESS_CHROME_PATTERNS) {
		if (pattern.test(userAgent)) {
			return true;
		}
	}

	// Check for general bot patterns
	for (const pattern of BOT_PATTERNS) {
		if (pattern.test(userAgent)) {
			return true;
		}
	}

	// Check for suspicious header combinations
	const hasSuspiciousHeaders = BOT_HEADERS.some(header => 
		headers.get(header) !== null
	);

	// Headless browsers often have specific header patterns
	const acceptLanguage = headers.get('accept-language');
	const acceptEncoding = headers.get('accept-encoding');
	
	// Headless Chrome often has minimal or specific headers
	if (!acceptLanguage || acceptLanguage.length < 5) {
		return true;
	}

	return false;
}

function getClientIP(headers: Headers): string {
	// Check various headers for IP address
	const xForwardedFor = headers.get('x-forwarded-for');
	if (xForwardedFor) {
		return xForwardedFor.split(',')[0].trim();
	}
	
	const xRealIP = headers.get('x-real-ip');
	if (xRealIP) {
		return xRealIP;
	}
	
	// Fallback - in production, you'd get this from the request
	return 'unknown';
}

function checkRateLimit(ip: string): boolean {
	const now = Date.now();
	const record = requestCounts.get(ip);
	const { maxRequests, windowMs } = botBlockerConfig.rateLimit;

	if (!record) {
		requestCounts.set(ip, { count: 1, resetTime: now + windowMs });
		return true;
	}

	if (now > record.resetTime) {
		// Reset the window
		requestCounts.set(ip, { count: 1, resetTime: now + windowMs });
		return true;
	}

	if (record.count >= maxRequests) {
		return false; // Rate limit exceeded
	}

	record.count++;
	return true;
}

function isBlockedIP(ip: string): boolean {
	// Check if IP is in the blocked list
	// You can add known bad IPs here or load from a database
	return blockedIPs.has(ip);
}

export const onRequest: MiddlewareHandler = async (context, next) => {
	const { request, url } = context;
	const headers = request.headers;
	const userAgent = headers.get('user-agent');
	const ip = getClientIP(headers);

	// Block if IP is in blocked list
	if (isBlockedIP(ip)) {
		return new Response('Forbidden', {
			status: 403,
			headers: {
				'Content-Type': 'text/plain',
			},
		});
	}

	// Check rate limiting
	if (!checkRateLimit(ip)) {
		// Add to blocked IPs after excessive requests
		blockedIPs.add(ip);
		return new Response('Too Many Requests', {
			status: 429,
			headers: {
				'Content-Type': 'text/plain',
				'Retry-After': '3600', // Retry after 1 hour
			},
		});
	}

	// Detect bots, especially headless Chrome
	if (isBot(userAgent, headers)) {
		// Log the bot attempt (in production, log to monitoring service)
		if (botBlockerConfig.logBotAttempts) {
			console.warn(`Bot detected: IP=${ip}, UA=${userAgent}, URL=${url.pathname}`);
		}
		
		// Add to blocked IPs
		blockedIPs.add(ip);

		// Return configured status code (410 Gone is better for stopping retries)
		return new Response('Gone', {
			status: botBlockerConfig.botResponseStatus,
			headers: {
				'Content-Type': 'text/plain',
				'Cache-Control': 'no-cache, no-store, must-revalidate',
			},
		});
	}

	// Check if request is for asset files (if your assets are referenced from your site)
	if (botBlockerConfig.blockAssetRequests) {
		const pathname = url.pathname;
		const isAssetRequest = /\.(jpg|jpeg|png|gif|svg|ico|css|js|woff|woff2|ttf|eot|pdf|zip|mp4|webm|mp3)$/i.test(pathname);
		
		if (isAssetRequest && isBot(userAgent, headers)) {
			// Block asset requests from bots
			return new Response('Forbidden', {
				status: 403,
				headers: {
					'Content-Type': 'text/plain',
				},
			});
		}
	}

	// Allow legitimate requests
	return next();
};
