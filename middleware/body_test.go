package middleware_test

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/brave/accounts/middleware"
	"github.com/brave/accounts/util"
	"github.com/stretchr/testify/suite"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) {
	return 0, errors.New("read failed")
}

type BufferBodyTestSuite struct {
	suite.Suite
	handler      http.Handler
	called       bool
	receivedBody []byte
}

func TestBufferBodyTestSuite(t *testing.T) {
	suite.Run(t, new(BufferBodyTestSuite))
}

func (suite *BufferBodyTestSuite) SetupTest() {
	suite.called = false
	suite.receivedBody = nil
	suite.handler = middleware.BufferBodyMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		suite.called = true
		var err error
		suite.receivedBody, err = io.ReadAll(r.Body)
		suite.Require().NoError(err)
		w.WriteHeader(http.StatusOK)
	}))
}

func (suite *BufferBodyTestSuite) TestPassesFullBody() {
	body := strings.Repeat("a", 1024)
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))

	resp := util.ExecuteTestRequest(req, suite.handler)
	suite.Equal(http.StatusOK, resp.Code)
	suite.True(suite.called)
	suite.Equal(body, string(suite.receivedBody))
}

func (suite *BufferBodyTestSuite) TestAllowsBodyAtLimit() {
	body := bytes.Repeat([]byte("a"), 512*1024)
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))

	resp := util.ExecuteTestRequest(req, suite.handler)
	suite.Equal(http.StatusOK, resp.Code)
	suite.True(suite.called)
	suite.Equal(body, suite.receivedBody)
}

func (suite *BufferBodyTestSuite) TestRejectsOversizedBody() {
	body := bytes.Repeat([]byte("a"), 512*1024+1)
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))

	resp := util.ExecuteTestRequest(req, suite.handler)
	suite.Equal(http.StatusRequestEntityTooLarge, resp.Code)
	suite.False(suite.called)
	util.AssertErrorResponseCode(suite.T(), resp, util.ErrRequestBodyTooLarge.Code)
}

func (suite *BufferBodyTestSuite) TestRejectsFailedBodyRead() {
	req := httptest.NewRequest(http.MethodPost, "/", errReader{})

	resp := util.ExecuteTestRequest(req, suite.handler)
	suite.Equal(http.StatusBadRequest, resp.Code)
	suite.False(suite.called)
}

func (suite *BufferBodyTestSuite) TestPassesRequestWithoutBody() {
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	resp := util.ExecuteTestRequest(req, suite.handler)
	suite.Equal(http.StatusOK, resp.Code)
	suite.True(suite.called)
	suite.Empty(suite.receivedBody)
}
