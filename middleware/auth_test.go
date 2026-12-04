package middleware_test

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/brave/accounts/datastore"
	"github.com/brave/accounts/middleware"
	"github.com/brave/accounts/services"
	"github.com/brave/accounts/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/suite"
)

type MiddlewareTestSuite struct {
	suite.Suite
	ds         *datastore.Datastore
	jwtService *services.JWTService
	account    *datastore.Account
}

func TestMiddlewareTestSuite(t *testing.T) {
	suite.Run(t, new(MiddlewareTestSuite))
}

func (suite *MiddlewareTestSuite) SetupTest() {
	var err error
	suite.ds, err = datastore.NewDatastore(datastore.PasswordAuthSessionVersion, false, true)
	suite.Require().NoError(err)

	suite.jwtService, err = services.NewJWTService(suite.ds, false)
	suite.Require().NoError(err)

	suite.account, err = suite.ds.GetOrCreateAccount("test@example.com")
	suite.Require().NoError(err)

	err = suite.ds.UpdateAccountLastEmailVerifiedAt(suite.account.ID, datastore.RegistrationIntent)
	suite.Require().NoError(err)
}

func (suite *MiddlewareTestSuite) TestAuthMiddleware() {
	// Create middleware
	mw := middleware.AuthMiddleware(suite.jwtService, suite.ds, 1, true, true)

	// Create test token
	session, err := suite.ds.CreateSession(suite.account.ID, datastore.PasswordAuthSessionVersion, "")
	suite.Require().NoError(err)
	token, err := suite.jwtService.CreateAuthToken(session.ID, nil, util.AccountsServiceName)
	suite.Require().NoError(err)

	expirationDuration := time.Second * 60
	childToken, err := suite.jwtService.CreateAuthToken(session.ID, &expirationDuration, util.EmailAliasesServiceName)
	suite.Require().NoError(err)

	expectedServiceName := "accounts"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctxSession := r.Context().Value(middleware.ContextSession).(*datastore.SessionWithAccountInfo)
		serviceName := r.Context().Value(middleware.ContextSessionServiceName).(string)
		suite.Equal(ctxSession.ID, session.ID)
		suite.Equal(ctxSession.Email, suite.account.Email)
		suite.Equal(expectedServiceName, serviceName)
		w.WriteHeader(http.StatusOK)
	})

	// Test valid request
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp := util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusOK, resp.Code)

	// Test invalid token
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer invalid")
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusUnauthorized, resp.Code)

	noneToken := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT","kid":1}`)) + "." + strings.Split(token, ".")[1] + "." + strings.Split(token, ".")[2]

	// Test alg=none token
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+noneToken)
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusUnauthorized, resp.Code)

	// Test missing token
	req = httptest.NewRequest("GET", "/", nil)
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusUnauthorized, resp.Code)

	// Test outdated session version
	mw = middleware.AuthMiddleware(suite.jwtService, suite.ds, 3, true, true)
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusForbidden, resp.Code)
	util.AssertErrorResponseCode(suite.T(), resp, util.ErrOutdatedSession.Code)

	// Test with enforcing accounts service name - child token should be rejected
	mw = middleware.AuthMiddleware(suite.jwtService, suite.ds, 1, true, true)
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+childToken)
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusForbidden, resp.Code)
	util.AssertErrorResponseCode(suite.T(), resp, util.ErrInvalidTokenAudience.Code)

	// Test without enforcing accounts service name - child token should be accepted
	expectedServiceName = util.EmailAliasesServiceName
	mw = middleware.AuthMiddleware(suite.jwtService, suite.ds, 1, false, true)
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+childToken)
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusOK, resp.Code)

	// Test session with unverified email
	err = suite.ds.DB.Model(&datastore.Account{}).Where("id = ?", session.AccountID).Update("last_email_verified_at", nil).Error
	suite.Require().NoError(err)
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusUnauthorized, resp.Code)

	err = suite.ds.UpdateAccountLastEmailVerifiedAt(session.AccountID, datastore.RegistrationIntent)
	suite.Require().NoError(err)

	// test expired child token
	expirationDuration = time.Second * -60
	childToken, err = suite.jwtService.CreateAuthToken(session.ID, &expirationDuration, util.EmailAliasesServiceName)
	suite.Require().NoError(err)
	mw = middleware.AuthMiddleware(suite.jwtService, suite.ds, 1, false, true)
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+childToken)
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusUnauthorized, resp.Code)
}

func (suite *MiddlewareTestSuite) TestServicesKeyMiddleware() {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Set services key
	testKey := "test-key"
	suite.T().Setenv("BRAVE_SERVICES_KEY", testKey)
	defer os.Unsetenv("BRAVE_SERVICES_KEY") //nolint:errcheck

	mw := middleware.ServicesKeyMiddleware(util.ProductionEnv)

	// Test valid key
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("braveservicekey", testKey)
	resp := util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusOK, resp.Code)

	// Test invalid key
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("braveservicekey", "wrong-key")
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusUnauthorized, resp.Code)

	// Test missing key
	req = httptest.NewRequest("GET", "/", nil)
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusUnauthorized, resp.Code)

	// Set multiple services keys
	suite.T().Setenv("BRAVE_SERVICES_KEY", ",test-key1,,test-key2,test-key3,")
	mw = middleware.ServicesKeyMiddleware(util.ProductionEnv)

	// Test first valid key
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("braveservicekey", "test-key1")
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusOK, resp.Code)

	// Test second valid key
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("braveservicekey", "test-key2")
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusOK, resp.Code)

	// Test missing key
	req = httptest.NewRequest("GET", "/", nil)
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusUnauthorized, resp.Code)
}

func (suite *MiddlewareTestSuite) TestAuthMiddlewareTokenErrors() {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	session, err := suite.ds.CreateSession(suite.account.ID, datastore.PasswordAuthSessionVersion, "")
	suite.Require().NoError(err)
	expiration := -time.Minute
	expiredAuthToken, err := suite.jwtService.CreateAuthToken(session.ID, &expiration, util.AccountsServiceName)
	suite.Require().NoError(err)

	verification, err := suite.ds.CreateVerification("test@example.com", "email-aliases", "verification")
	suite.Require().NoError(err)
	expiredVerificationToken, err := suite.jwtService.CreateVerificationToken(verification.ID, -time.Minute, verification.Service)
	suite.Require().NoError(err)

	middlewares := []http.Handler{
		middleware.AuthMiddleware(suite.jwtService, suite.ds, 1, false, true)(handler),
		middleware.VerificationAuthMiddleware(suite.jwtService, suite.ds, true)(handler),
	}
	expiredTokens := []string{expiredAuthToken, expiredVerificationToken}

	for i, mw := range middlewares {
		// Missing token
		req := httptest.NewRequest("GET", "/", nil)
		resp := util.ExecuteTestRequest(req, mw)
		suite.Equal(http.StatusUnauthorized, resp.Code)
		util.AssertErrorResponseCode(suite.T(), resp, util.ErrMissingToken.Code)

		// Invalid token
		req = httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Authorization", "Bearer notavalidtoken")
		resp = util.ExecuteTestRequest(req, mw)
		suite.Equal(http.StatusUnauthorized, resp.Code)
		util.AssertErrorResponseCode(suite.T(), resp, util.ErrInvalidToken.Code)

		// Expired token
		req = httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Authorization", "Bearer "+expiredTokens[i])
		resp = util.ExecuteTestRequest(req, mw)
		suite.Equal(http.StatusUnauthorized, resp.Code)
		util.AssertErrorResponseCode(suite.T(), resp, util.ErrExpiredToken.Code)
	}
}

func (suite *MiddlewareTestSuite) TestVerificationAuthMiddleware() {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verification := r.Context().Value(middleware.ContextVerification).(*datastore.Verification)
		assert.NotNil(suite.T(), verification)
		w.WriteHeader(http.StatusOK)
	})

	// Create middleware
	mw := middleware.VerificationAuthMiddleware(suite.jwtService, suite.ds, true)

	// Create test verification
	verification, err := suite.ds.CreateVerification("test@example.com", "email-aliases", "verification")
	suite.Require().NoError(err)
	token, err := suite.jwtService.CreateVerificationToken(verification.ID, time.Minute*30, verification.Service)
	suite.Require().NoError(err)

	// Test valid request
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp := util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusOK, resp.Code)

	// Test expired verification
	err = suite.ds.DB.Model(&datastore.Verification{}).Where("id = ?", verification.ID).Update("created_at", time.Now().Add(-45*time.Minute)).Error
	suite.Require().NoError(err)

	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusNotFound, resp.Code)
	util.AssertErrorResponseCode(suite.T(), resp, util.ErrVerificationNotFound.Code)

	// Test invalid token
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer invalid")
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusUnauthorized, resp.Code)

	// Test missing token
	req = httptest.NewRequest("GET", "/", nil)
	resp = util.ExecuteTestRequest(req, mw(handler))
	suite.Equal(http.StatusUnauthorized, resp.Code)
}
