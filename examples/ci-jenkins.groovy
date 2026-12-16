pipeline {
  agent any
  stages {
    stage('LockCheck') {
      steps { sh 'pip install -e . pytest && pytest -q' }
    }
  }
}
