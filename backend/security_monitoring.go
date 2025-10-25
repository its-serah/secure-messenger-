package main

import (
	"fmt"
	"math"
	"sync"
	"time"
)

// SecurityMonitor provides comprehensive security monitoring and threat detection
type SecurityMonitor struct {
	metrics        *SecurityMetrics
	threatDetector *ThreatDetector
	alerts         *SecurityAlerts
	rateLimiter    *RateLimiter
	mutex          sync.RWMutex
}

// SecurityMetrics tracks various security metrics
type SecurityMetrics struct {
	LoginAttempts        map[string][]int64 // userID -> timestamps
	FailedLogins         map[string]int     // userID -> count
	MessagesSent         map[string]int     // userID -> count
	KeyExchanges         map[string]int     // userID -> count
	EncryptionFailures   int
	DecryptionFailures   int
	SuspiciousActivities []SuspiciousActivity
	TrafficPatterns      *TrafficAnalyzer
	
	// Timing attack detection
	OperationTimings map[string][]float64 // operation -> timings in milliseconds
	
	mutex sync.RWMutex
}

// ThreatDetector identifies potential security threats
type ThreatDetector struct {
	bruteForceThreshold    int
	suspiciousIPThreshold  int
	encryptionFailureLimit int
	rateLimitThreshold     int
	compromiseIndicators   []CompromiseIndicator
	
	// Behavioral analysis
	userBehaviorProfiles map[string]*UserBehaviorProfile
	anomalyThreshold     float64
	
	mutex sync.RWMutex
}

// SecurityAlerts manages security alert notifications
type SecurityAlerts struct {
	activeAlerts   []SecurityAlert
	alertHistory   []SecurityAlert
	alertHandlers  map[AlertType][]AlertHandler
	suppressedAlerts map[string]time.Time // alertID -> suppress until
	
	mutex sync.RWMutex
}

// RateLimiter implements adaptive rate limiting
type RateLimiter struct {
	userLimits    map[string]*UserRateLimit
	globalLimits  *GlobalRateLimit
	adaptiveMode  bool
	
	mutex sync.RWMutex
}

// Supporting structures

// SuspiciousActivity represents a detected suspicious activity
type SuspiciousActivity struct {
	Timestamp   int64
	UserID      string
	Activity    string
	Severity    ThreatLevel
	Details     string
	IPAddress   string
	UserAgent   string
	Resolved    bool
}

// CompromiseIndicator represents indicators of potential key compromise
type CompromiseIndicator struct {
	Type        string // "timing", "pattern", "failure_rate", "behavioral"
	Description string
	Detected    int64
	UserID      string
	Confidence  float64 // 0.0 - 1.0
	Evidence    []string
}

// UserBehaviorProfile tracks user behavior patterns
type UserBehaviorProfile struct {
	UserID           string
	TypicalHours     []int     // Hours when user is typically active
	MessageFrequency float64   // Messages per hour average
	SessionDurations []float64 // Session durations in minutes
	GeographicRegion string    // Typical geographic region
	DeviceFingerprints []string // Known device fingerprints
	LastUpdated      int64
	
	// Statistical baselines
	BaselineActivity float64
	ActivityVariance float64
}

// TrafficAnalyzer analyzes communication patterns
type TrafficAnalyzer struct {
	MessageVolumes   map[int64]int // timestamp_hour -> count
	PeakHours        []int
	UnusualPatterns  []TrafficAnomaly
	CoverTrafficRatio float64
	
	mutex sync.RWMutex
}

// SecurityAlert represents a security alert
type SecurityAlert struct {
	ID          string
	Type        AlertType
	Severity    ThreatLevel
	Message     string
	Details     map[string]interface{}
	Timestamp   int64
	UserID      string
	IPAddress   string
	Resolved    bool
	ResolvedBy  string
	ResolvedAt  int64
}

// UserRateLimit tracks rate limits per user
type UserRateLimit struct {
	UserID       string
	RequestCount int
	WindowStart  int64
	Blocked      bool
	BlockedUntil int64
}

// GlobalRateLimit tracks global rate limits
type GlobalRateLimit struct {
	TotalRequests     int
	WindowStart       int64
	SuspiciousIPs     map[string]int
	BlockedIPs        map[string]int64 // IP -> blocked until timestamp
}

// TrafficAnomaly represents unusual traffic patterns
type TrafficAnomaly struct {
	Timestamp   int64
	Type        string // "volume_spike", "unusual_timing", "geographic_anomaly"
	Description string
	Severity    ThreatLevel
}

// Enums and constants

type ThreatLevel int

const (
	ThreatLevelLow ThreatLevel = iota
	ThreatLevelMedium
	ThreatLevelHigh
	ThreatLevelCritical
)

type AlertType int

const (
	AlertBruteForce AlertType = iota
	AlertEncryptionFailure
	AlertUnusualActivity
	AlertKeyCompromise
	AlertRateLimit
	AlertGeographicAnomaly
	AlertTimingAttack
)

// AlertHandler function signature
type AlertHandler func(alert SecurityAlert) error

// NewSecurityMonitor creates a new security monitoring system
func NewSecurityMonitor() *SecurityMonitor {
	return &SecurityMonitor{
		metrics: &SecurityMetrics{
			LoginAttempts:      make(map[string][]int64),
			FailedLogins:       make(map[string]int),
			MessagesSent:       make(map[string]int),
			KeyExchanges:       make(map[string]int),
			OperationTimings:   make(map[string][]float64),
			TrafficPatterns:    NewTrafficAnalyzer(),
		},
		threatDetector: &ThreatDetector{
			bruteForceThreshold:    5,
			suspiciousIPThreshold:  10,
			encryptionFailureLimit: 3,
			rateLimitThreshold:     100,
			userBehaviorProfiles:   make(map[string]*UserBehaviorProfile),
			anomalyThreshold:       0.8,
		},
		alerts: &SecurityAlerts{
			activeAlerts:     make([]SecurityAlert, 0),
			alertHistory:     make([]SecurityAlert, 0),
			alertHandlers:    make(map[AlertType][]AlertHandler),
			suppressedAlerts: make(map[string]time.Time),
		},
		rateLimiter: &RateLimiter{
			userLimits:   make(map[string]*UserRateLimit),
			globalLimits: &GlobalRateLimit{
				SuspiciousIPs: make(map[string]int),
				BlockedIPs:    make(map[string]int64),
			},
			adaptiveMode: true,
		},
	}
}

// Core monitoring functions

// RecordLoginAttempt records a login attempt for analysis
func (sm *SecurityMonitor) RecordLoginAttempt(userID, ipAddress string, success bool, duration float64) {
	sm.metrics.mutex.Lock()
	defer sm.metrics.mutex.Unlock()

	timestamp := time.Now().Unix()
	
	// Record login attempt
	if _, exists := sm.metrics.LoginAttempts[userID]; !exists {
		sm.metrics.LoginAttempts[userID] = make([]int64, 0)
	}
	sm.metrics.LoginAttempts[userID] = append(sm.metrics.LoginAttempts[userID], timestamp)
	
	// Record timing for timing attack detection
	if _, exists := sm.metrics.OperationTimings["login"]; !exists {
		sm.metrics.OperationTimings["login"] = make([]float64, 0)
	}
	sm.metrics.OperationTimings["login"] = append(sm.metrics.OperationTimings["login"], duration)
	
	// Track failed logins
	if !success {
		sm.metrics.FailedLogins[userID]++
		
		// Check for brute force attack
		if sm.metrics.FailedLogins[userID] >= sm.threatDetector.bruteForceThreshold {
			sm.triggerAlert(AlertBruteForce, ThreatLevelHigh, 
				fmt.Sprintf("Brute force attack detected for user %s", userID),
				map[string]interface{}{
					"user_id":      userID,
					"ip_address":   ipAddress,
					"failed_count": sm.metrics.FailedLogins[userID],
				})
		}
	} else {
		// Reset failed login count on successful login
		sm.metrics.FailedLogins[userID] = 0
	}
	
	// Detect timing attacks
	sm.detectTimingAttack("login", duration)
	
	// Update user behavior profile
	sm.updateUserBehaviorProfile(userID, "login", map[string]interface{}{
		"success":   success,
		"timestamp": timestamp,
		"duration":  duration,
	})
}

// RecordEncryptionOperation records encryption/decryption operations
func (sm *SecurityMonitor) RecordEncryptionOperation(operation, userID string, success bool, duration float64) {
	sm.metrics.mutex.Lock()
	defer sm.metrics.mutex.Unlock()

	if !success {
		if operation == "encrypt" {
			sm.metrics.EncryptionFailures++
		} else if operation == "decrypt" {
			sm.metrics.DecryptionFailures++
		}
		
		// Check for potential key compromise
		if sm.metrics.EncryptionFailures+sm.metrics.DecryptionFailures > sm.threatDetector.encryptionFailureLimit {
			sm.triggerAlert(AlertEncryptionFailure, ThreatLevelMedium,
				"High number of encryption failures detected",
				map[string]interface{}{
					"encryption_failures": sm.metrics.EncryptionFailures,
					"decryption_failures": sm.metrics.DecryptionFailures,
					"user_id":            userID,
				})
		}
	}
	
	// Record timing
	if _, exists := sm.metrics.OperationTimings[operation]; !exists {
		sm.metrics.OperationTimings[operation] = make([]float64, 0)
	}
	sm.metrics.OperationTimings[operation] = append(sm.metrics.OperationTimings[operation], duration)
	
	// Detect timing attacks
	sm.detectTimingAttack(operation, duration)
}

// RecordMessageActivity records messaging activity
func (sm *SecurityMonitor) RecordMessageActivity(userID string, messageCount int) {
	sm.metrics.mutex.Lock()
	defer sm.metrics.mutex.Unlock()

	sm.metrics.MessagesSent[userID] += messageCount
	
	// Analyze traffic patterns
	hour := time.Now().Hour()
	timestamp := time.Now().Unix() / 3600 // Hour timestamp
	sm.metrics.TrafficPatterns.RecordActivity(timestamp, messageCount)
	
	// Update user behavior profile
	sm.updateUserBehaviorProfile(userID, "message", map[string]interface{}{
		"count":     messageCount,
		"hour":      hour,
		"timestamp": time.Now().Unix(),
	})
}

// Threat detection functions

// detectTimingAttack detects potential timing attacks
func (sm *SecurityMonitor) detectTimingAttack(operation string, currentTiming float64) {
	timings := sm.metrics.OperationTimings[operation]
	if len(timings) < 10 {
		return // Need more samples
	}
	
	// Calculate statistical measures
	mean := calculateMean(timings)
	stddev := calculateStdDev(timings, mean)
	
	// Check if current timing is suspicious (outside 3 standard deviations)
	if math.Abs(currentTiming-mean) > 3*stddev {
		sm.triggerAlert(AlertTimingAttack, ThreatLevelMedium,
			fmt.Sprintf("Potential timing attack detected on %s operation", operation),
			map[string]interface{}{
				"operation":      operation,
				"current_timing": currentTiming,
				"mean_timing":    mean,
				"std_deviation":  stddev,
			})
	}
}

// detectBehavioralAnomaly detects unusual user behavior
func (sm *SecurityMonitor) detectBehavioralAnomaly(userID string, currentActivity map[string]interface{}) {
	sm.threatDetector.mutex.RLock()
	profile, exists := sm.threatDetector.userBehaviorProfiles[userID]
	sm.threatDetector.mutex.RUnlock()
	
	if !exists {
		return // No baseline yet
	}
	
	// Calculate anomaly score based on various factors
	anomalyScore := 0.0
	
	// Check time-based anomalies
	currentHour := time.Now().Hour()
	if !contains(profile.TypicalHours, currentHour) {
		anomalyScore += 0.3
	}
	
	// Check activity frequency anomalies
	if activityType, ok := currentActivity["type"].(string); ok {
		if activityType == "message" {
			if count, ok := currentActivity["count"].(int); ok {
				expectedRate := profile.MessageFrequency
				actualRate := float64(count)
				deviation := math.Abs(actualRate-expectedRate) / expectedRate
				if deviation > 0.5 {
					anomalyScore += 0.4
				}
			}
		}
	}
	
	// Trigger alert if anomaly score exceeds threshold
	if anomalyScore >= sm.threatDetector.anomalyThreshold {
		sm.triggerAlert(AlertUnusualActivity, ThreatLevelMedium,
			fmt.Sprintf("Behavioral anomaly detected for user %s", userID),
			map[string]interface{}{
				"user_id":       userID,
				"anomaly_score": anomalyScore,
				"activity":      currentActivity,
			})
	}
}

// Rate limiting functions

// CheckRateLimit checks if a request should be rate limited
func (sm *SecurityMonitor) CheckRateLimit(userID, ipAddress string) bool {
	sm.rateLimiter.mutex.Lock()
	defer sm.rateLimiter.mutex.Unlock()

	now := time.Now().Unix()
	windowDuration := int64(3600) // 1 hour window
	
	// Check user-specific rate limit
	userLimit, exists := sm.rateLimiter.userLimits[userID]
	if !exists {
		userLimit = &UserRateLimit{
			UserID:      userID,
			WindowStart: now,
		}
		sm.rateLimiter.userLimits[userID] = userLimit
	}
	
	// Reset window if needed
	if now-userLimit.WindowStart > windowDuration {
		userLimit.RequestCount = 0
		userLimit.WindowStart = now
		userLimit.Blocked = false
	}
	
	// Check if user is currently blocked
	if userLimit.Blocked && now < userLimit.BlockedUntil {
		return false // Rate limited
	}
	
	// Increment request count
	userLimit.RequestCount++
	
	// Check if user exceeds threshold
	threshold := sm.threatDetector.rateLimitThreshold
	if sm.rateLimiter.adaptiveMode {
		// Adaptive threshold based on global activity
		globalActivity := sm.rateLimiter.globalLimits.TotalRequests
		if globalActivity > 1000 {
			threshold = threshold / 2 // Lower threshold during high activity
		}
	}
	
	if userLimit.RequestCount > threshold {
		userLimit.Blocked = true
		userLimit.BlockedUntil = now + 3600 // Block for 1 hour
		
		sm.triggerAlert(AlertRateLimit, ThreatLevelMedium,
			fmt.Sprintf("Rate limit exceeded for user %s", userID),
			map[string]interface{}{
				"user_id":       userID,
				"ip_address":    ipAddress,
				"request_count": userLimit.RequestCount,
				"threshold":     threshold,
			})
		
		return false // Rate limited
	}
	
	// Update global limits
	sm.rateLimiter.globalLimits.TotalRequests++
	
	return true // Request allowed
}

// Alert management functions

// triggerAlert creates and triggers a security alert
func (sm *SecurityMonitor) triggerAlert(alertType AlertType, severity ThreatLevel, message string, details map[string]interface{}) {
	sm.alerts.mutex.Lock()
	defer sm.alerts.mutex.Unlock()

	alert := SecurityAlert{
		ID:        fmt.Sprintf("alert-%d", time.Now().Unix()),
		Type:      alertType,
		Severity:  severity,
		Message:   message,
		Details:   details,
		Timestamp: time.Now().Unix(),
		Resolved:  false,
	}
	
	// Add user ID and IP if available
	if userID, ok := details["user_id"].(string); ok {
		alert.UserID = userID
	}
	if ipAddress, ok := details["ip_address"].(string); ok {
		alert.IPAddress = ipAddress
	}
	
	// Check if alert is suppressed
	if suppressUntil, exists := sm.alerts.suppressedAlerts[alert.ID]; exists {
		if time.Now().Before(suppressUntil) {
			return // Alert is suppressed
		}
	}
	
	// Add to active alerts
	sm.alerts.activeAlerts = append(sm.alerts.activeAlerts, alert)
	sm.alerts.alertHistory = append(sm.alerts.alertHistory, alert)
	
	// Execute alert handlers
	if handlers, exists := sm.alerts.alertHandlers[alertType]; exists {
		for _, handler := range handlers {
			go handler(alert) // Execute in goroutine to avoid blocking
		}
	}
}

// Helper functions

// updateUserBehaviorProfile updates the behavior profile for a user
func (sm *SecurityMonitor) updateUserBehaviorProfile(userID, activityType string, data map[string]interface{}) {
	sm.threatDetector.mutex.Lock()
	defer sm.threatDetector.mutex.Unlock()

	profile, exists := sm.threatDetector.userBehaviorProfiles[userID]
	if !exists {
		profile = &UserBehaviorProfile{
			UserID:             userID,
			TypicalHours:       make([]int, 0),
			SessionDurations:   make([]float64, 0),
			DeviceFingerprints: make([]string, 0),
			LastUpdated:        time.Now().Unix(),
		}
		sm.threatDetector.userBehaviorProfiles[userID] = profile
	}
	
	// Update based on activity type
	switch activityType {
	case "login":
		if timestamp, ok := data["timestamp"].(int64); ok {
			hour := time.Unix(timestamp, 0).Hour()
			if !contains(profile.TypicalHours, hour) {
				profile.TypicalHours = append(profile.TypicalHours, hour)
			}
		}
		
	case "message":
		if count, ok := data["count"].(int); ok {
			// Update message frequency (exponential moving average)
			alpha := 0.1
			profile.MessageFrequency = alpha*float64(count) + (1-alpha)*profile.MessageFrequency
		}
	}
	
	profile.LastUpdated = time.Now().Unix()
	
	// Check for behavioral anomalies
	go sm.detectBehavioralAnomaly(userID, data)
}

// NewTrafficAnalyzer creates a new traffic analyzer
func NewTrafficAnalyzer() *TrafficAnalyzer {
	return &TrafficAnalyzer{
		MessageVolumes:  make(map[int64]int),
		PeakHours:       make([]int, 0),
		UnusualPatterns: make([]TrafficAnomaly, 0),
	}
}

// RecordActivity records traffic activity for analysis
func (ta *TrafficAnalyzer) RecordActivity(timestamp int64, count int) {
	ta.mutex.Lock()
	defer ta.mutex.Unlock()

	ta.MessageVolumes[timestamp] += count
	
	// Analyze for anomalies
	ta.detectVolumeSpikes(timestamp, count)
}

// detectVolumeSpikes detects unusual spikes in message volume
func (ta *TrafficAnalyzer) detectVolumeSpikes(timestamp int64, currentCount int) {
	// Calculate moving average of recent activity
	recentActivity := make([]int, 0)
	for ts, count := range ta.MessageVolumes {
		if timestamp-ts <= 24 { // Last 24 hours
			recentActivity = append(recentActivity, count)
		}
	}
	
	if len(recentActivity) < 5 {
		return // Not enough data
	}
	
	average := 0.0
	for _, count := range recentActivity {
		average += float64(count)
	}
	average /= float64(len(recentActivity))
	
	// Check if current volume is significantly higher
	if float64(currentCount) > average*3 {
		anomaly := TrafficAnomaly{
			Timestamp:   timestamp,
			Type:        "volume_spike",
			Description: fmt.Sprintf("Traffic volume spike: %d (avg: %.1f)", currentCount, average),
			Severity:    ThreatLevelMedium,
		}
		ta.UnusualPatterns = append(ta.UnusualPatterns, anomaly)
	}
}

// Utility functions

func calculateMean(values []float64) float64 {
	sum := 0.0
	for _, v := range values {
		sum += v
	}
	return sum / float64(len(values))
}

func calculateStdDev(values []float64, mean float64) float64 {
	sum := 0.0
	for _, v := range values {
		sum += math.Pow(v-mean, 2)
	}
	return math.Sqrt(sum / float64(len(values)))
}

func contains(slice []int, item int) bool {
	for _, v := range slice {
		if v == item {
			return true
		}
	}
	return false
}

// Public API functions

// GetSecurityMetrics returns current security metrics
func (sm *SecurityMonitor) GetSecurityMetrics() map[string]interface{} {
	sm.metrics.mutex.RLock()
	defer sm.metrics.mutex.RUnlock()

	return map[string]interface{}{
		"encryption_failures":   sm.metrics.EncryptionFailures,
		"decryption_failures":   sm.metrics.DecryptionFailures,
		"total_users_tracked":   len(sm.metrics.LoginAttempts),
		"active_alerts":         len(sm.alerts.activeAlerts),
		"suspicious_activities": len(sm.metrics.SuspiciousActivities),
		"rate_limited_users":    sm.countRateLimitedUsers(),
	}
}

// GetActiveAlerts returns currently active security alerts
func (sm *SecurityMonitor) GetActiveAlerts() []SecurityAlert {
	sm.alerts.mutex.RLock()
	defer sm.alerts.mutex.RUnlock()

	return append([]SecurityAlert(nil), sm.alerts.activeAlerts...) // Return copy
}

// ResolveAlert marks an alert as resolved
func (sm *SecurityMonitor) ResolveAlert(alertID, resolvedBy string) error {
	sm.alerts.mutex.Lock()
	defer sm.alerts.mutex.Unlock()

	for i, alert := range sm.alerts.activeAlerts {
		if alert.ID == alertID {
			sm.alerts.activeAlerts[i].Resolved = true
			sm.alerts.activeAlerts[i].ResolvedBy = resolvedBy
			sm.alerts.activeAlerts[i].ResolvedAt = time.Now().Unix()
			
			// Remove from active alerts
			sm.alerts.activeAlerts = append(sm.alerts.activeAlerts[:i], sm.alerts.activeAlerts[i+1:]...)
			return nil
		}
	}
	
	return fmt.Errorf("alert not found")
}

// countRateLimitedUsers counts how many users are currently rate limited
func (sm *SecurityMonitor) countRateLimitedUsers() int {
	count := 0
	now := time.Now().Unix()
	
	for _, userLimit := range sm.rateLimiter.userLimits {
		if userLimit.Blocked && now < userLimit.BlockedUntil {
			count++
		}
	}
	
	return count
}
